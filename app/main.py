from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from functools import partial
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlencode

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import database
from .config import BASE_DIR, DB_PATH, DETECTIONS_PAGE_SIZE, ENGINE_VERSION, MAX_UPLOAD_MB, UPLOAD_DIR
from .services import AnalysisFailedError, AnalysisService, RunExportService
from .uploads import (
    BinaryUploadError,
    EmptyUploadError,
    InvalidFilenameError,
    StoredUpload,
    UploadStore,
    UploadTooLargeError,
    UploadValidationError,
)

templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))
logger = logging.getLogger(__name__)


def create_app(
    *,
    db_path: Path | str = DB_PATH,
    upload_dir: Path | str = UPLOAD_DIR,
    max_upload_mb: int = MAX_UPLOAD_MB,
    analysis_service: AnalysisService | None = None,
    upload_store: UploadStore | None = None,
) -> FastAPI:
    service = analysis_service or AnalysisService(db_path)
    store = upload_store or UploadStore(
        upload_dir,
        max_bytes=max_upload_mb * 1024 * 1024,
    )
    export_service = RunExportService(service.db_path)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        await run_in_threadpool(service.initialize)
        await run_in_threadpool(store.initialize)
        yield

    application = FastAPI(
        title="LogTriage",
        description="Herramienta local para la interpretación de logs de seguridad en aplicaciones web.",
        version=ENGINE_VERSION,
        lifespan=lifespan,
    )
    application.state.analysis_service = service
    application.state.upload_store = store
    application.mount(
        "/static",
        StaticFiles(directory=str(BASE_DIR / "app" / "static")),
        name="static",
    )

    @application.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        return response

    @application.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        if _wants_html(request):
            return _error_response(request, exc.status_code, exc.detail)
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        if _wants_html(request):
            return _error_response(
                request,
                422,
                "Revisa los filtros o campos enviados y vuelve a intentarlo.",
            )
        return JSONResponse(status_code=422, content={"detail": jsonable_encoder(exc.errors())})

    @application.exception_handler(Exception)
    async def unexpected_exception_handler(request: Request, exc: Exception):
        logger.exception("Error no controlado al procesar %s", request.url.path, exc_info=exc)
        if _wants_html(request):
            return _error_response(
                request,
                500,
                "El servidor detuvo el análisis. El archivo original no fue modificado.",
            )
        return JSONResponse(status_code=500, content={"detail": "Error interno del servidor."})

    @application.get("/", response_class=HTMLResponse)
    def index(request: Request):
        runs = database.fetch_runs(service.db_path)
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={"runs": runs, "max_upload_mb": max_upload_mb},
        )

    @application.post("/upload")
    async def upload_log(file: Annotated[UploadFile, File()]):
        if not file.filename:
            raise HTTPException(
                status_code=400,
                detail="Debe seleccionar un archivo de log.",
            )

        try:
            await file.seek(0)
            stored = await run_in_threadpool(
                store.save_stream,
                file.file,
                file.filename,
            )
        except UploadValidationError as exc:
            raise _upload_http_exception(exc, store.max_bytes) from exc
        finally:
            await file.close()

        run_id = await _analyze_stored(service, stored)
        return RedirectResponse(url=f"/runs/{run_id}", status_code=303)

    @application.post("/analyze-sample")
    async def analyze_sample():
        sample = BASE_DIR / "samples" / "sample_security_logs.log"
        if not sample.exists():
            raise HTTPException(
                status_code=404,
                detail="No se encontró el archivo de muestra.",
            )
        try:
            stored = await run_in_threadpool(partial(store.save_path, sample, original_filename=sample.name))
        except UploadValidationError as exc:
            raise _upload_http_exception(exc, store.max_bytes) from exc
        run_id = await _analyze_stored(service, stored)
        return RedirectResponse(url=f"/runs/{run_id}", status_code=303)

    @application.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_detail(
        request: Request,
        run_id: int,
        severity: Annotated[Literal["Crítica", "Alta", "Media", "Baja"] | None, Query()] = None,
        family: Annotated[str | None, Query(max_length=100)] = None,
        confidence: Annotated[Literal["Alta", "Media", "Baja"] | None, Query()] = None,
        ip: Annotated[str | None, Query(max_length=64)] = None,
        status_code: Annotated[int | None, Query(ge=100, le=599)] = None,
        page: Annotated[int, Query(ge=1)] = 1,
    ):
        run = database.fetch_run(run_id, service.db_path)
        if run is None:
            raise HTTPException(status_code=404, detail="Ejecución no encontrada.")
        filters: dict[str, str | int | None] = {
            "severity": severity or None,
            "family": family or None,
            "confidence": confidence or None,
            "ip": ip or None,
            "status_code": status_code,
        }
        total_filtered = database.count_detections(run_id, filters, service.db_path)
        total_pages = max(1, (total_filtered + DETECTIONS_PAGE_SIZE - 1) // DETECTIONS_PAGE_SIZE)
        current_page = min(page, total_pages)
        detections = database.fetch_detections(
            run_id,
            filters,
            service.db_path,
            limit=DETECTIONS_PAGE_SIZE,
            offset=(current_page - 1) * DETECTIONS_PAGE_SIZE,
        )
        summary = database.fetch_summary(run_id, service.db_path)
        return templates.TemplateResponse(
            request=request,
            name="run_detail.html",
            context={
                "run": run,
                "detections": detections,
                "summary": summary,
                "filters": filters,
                "detection_total_filtered": total_filtered,
                "pagination": _pagination_context(
                    run_id,
                    filters,
                    current_page,
                    total_pages,
                ),
            },
        )

    @application.get("/runs/{run_id}/export.json")
    def export_json(run_id: int):
        if database.fetch_run(run_id, service.db_path) is None:
            raise HTTPException(status_code=404, detail="Ejecución no encontrada.")
        content = export_service.export_json(run_id)
        return Response(
            content=content,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=logtriage_run_{run_id}.json"},
        )

    @application.get("/runs/{run_id}/export.csv")
    def export_csv(run_id: int):
        if database.fetch_run(run_id, service.db_path) is None:
            raise HTTPException(status_code=404, detail="Ejecución no encontrada.")
        content = export_service.export_csv(run_id)
        return Response(
            content=content,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=logtriage_run_{run_id}.csv"},
        )

    @application.get("/health")
    def health():
        if not service.healthcheck():
            return JSONResponse(
                status_code=503,
                content={"status": "error", "database": "unavailable"},
            )
        return {"status": "ok", "database": "ok"}

    return application


async def _analyze_stored(
    service: AnalysisService,
    stored: StoredUpload,
) -> int:
    try:
        return await run_in_threadpool(
            partial(
                service.analyze_file,
                stored.path,
                original_filename=stored.original_filename,
                file_hash=stored.file_hash,
            )
        )
    except AnalysisFailedError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"El análisis no pudo completarse. Ejecución: {exc.run_id}.",
        ) from exc


def _upload_http_exception(
    error: UploadValidationError,
    max_bytes: int,
) -> HTTPException:
    if isinstance(error, UploadTooLargeError):
        limit_mb = max_bytes / (1024 * 1024)
        return HTTPException(
            status_code=413,
            detail=f"El archivo supera el límite de {limit_mb:g} MB.",
        )
    if isinstance(error, BinaryUploadError):
        return HTTPException(
            status_code=415,
            detail="El archivo parece binario; seleccione un log de texto.",
        )
    if isinstance(error, EmptyUploadError | InvalidFilenameError):
        return HTTPException(status_code=400, detail=str(error))
    return HTTPException(status_code=400, detail="El archivo no es válido.")


def _wants_html(request: Request) -> bool:
    if request.url.path == "/health" or "/export." in request.url.path:
        return False
    return "text/html" in request.headers.get("accept", "").lower()


def _error_response(request: Request, status_code: int, detail: object) -> HTMLResponse:
    titles = {
        400: "Solicitud no válida",
        404: "Recurso no encontrado",
        413: "El archivo supera el límite permitido",
        415: "Archivo no compatible",
        422: "Filtros o datos no válidos",
        500: "Error interno",
        503: "Servicio no disponible",
    }
    safe_detail = detail if isinstance(detail, str) else "La solicitud no pudo procesarse."
    return templates.TemplateResponse(
        request=request,
        name="error.html",
        context={
            "status_code": status_code,
            "title": titles.get(status_code, "Error interno"),
            "detail": safe_detail,
        },
        status_code=status_code,
    )


def _pagination_context(
    run_id: int,
    filters: dict[str, str | int | None],
    page: int,
    pages: int,
) -> dict[str, int | str | None]:
    base_params = {key: value for key, value in filters.items() if value not in (None, "")}

    def page_url(target_page: int) -> str:
        query = urlencode({**base_params, "page": target_page})
        return f"/runs/{run_id}?{query}"

    return {
        "page": page,
        "pages": pages,
        "previous_url": page_url(page - 1) if page > 1 else None,
        "next_url": page_url(page + 1) if page < pages else None,
    }


app = create_app()
