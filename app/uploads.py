from __future__ import annotations

import hashlib
import os
import re
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

_FILENAME_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_SUFFIX = re.compile(r"[^A-Za-z0-9._-]")
_TEXT_WHITESPACE = b" \t\r\n\f\v"


class UploadValidationError(ValueError):
    """Error de validación de un archivo antes de iniciar su análisis."""


class InvalidFilenameError(UploadValidationError):
    pass


class UploadTooLargeError(UploadValidationError):
    pass


class EmptyUploadError(UploadValidationError):
    pass


class BinaryUploadError(UploadValidationError):
    pass


@dataclass(frozen=True, slots=True)
class StoredUpload:
    original_filename: str
    path: Path
    size: int
    file_hash: str


class UploadStore:
    """Almacena streams en nombres opacos, sin sobrescrituras y con límite estricto."""

    def __init__(
        self,
        directory: Path | str,
        *,
        max_bytes: int,
        chunk_size: int = 1024 * 1024,
        binary_probe_bytes: int = 8192,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes debe ser mayor que cero")
        if chunk_size <= 0:
            raise ValueError("chunk_size debe ser mayor que cero")
        self.directory = Path(directory)
        self.max_bytes = max_bytes
        self.chunk_size = chunk_size
        self.binary_probe_bytes = binary_probe_bytes

    def initialize(self) -> None:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with suppress(OSError):
            self.directory.chmod(0o700)

    def save_stream(self, stream: BinaryIO, original_filename: str) -> StoredUpload:
        self.initialize()
        safe_name = _safe_original_filename(original_filename)
        target, destination = self._open_target(Path(safe_name).suffix)
        digest = hashlib.sha256()
        size = 0
        has_content = False
        probe = bytearray()

        try:
            with destination:
                while True:
                    chunk = stream.read(self.chunk_size)
                    if not chunk:
                        break
                    if not isinstance(chunk, bytes):
                        raise UploadValidationError("El stream del archivo no es binario.")

                    size += len(chunk)
                    if size > self.max_bytes:
                        raise UploadTooLargeError(f"El archivo supera el límite de {self.max_bytes} bytes.")

                    digest.update(chunk)
                    has_content = has_content or bool(chunk.strip(_TEXT_WHITESPACE))
                    if len(probe) < self.binary_probe_bytes:
                        remaining = self.binary_probe_bytes - len(probe)
                        probe.extend(chunk[:remaining])

                    destination.write(chunk)

                if size == 0 or not has_content:
                    raise EmptyUploadError("El archivo está vacío.")
                if _is_probably_binary(bytes(probe)):
                    raise BinaryUploadError("El archivo parece contener datos binarios.")

                destination.flush()
                os.fsync(destination.fileno())
        except Exception:
            target.unlink(missing_ok=True)
            raise

        return StoredUpload(
            original_filename=safe_name,
            path=target,
            size=size,
            file_hash=digest.hexdigest(),
        )

    def save_path(
        self,
        source: Path | str,
        *,
        original_filename: str | None = None,
    ) -> StoredUpload:
        source_path = Path(source)
        with source_path.open("rb") as stream:
            return self.save_stream(stream, original_filename or source_path.name)

    def _open_target(self, suffix: str) -> tuple[Path, BinaryIO]:
        clean_suffix = _SAFE_SUFFIX.sub("", suffix)[:20]
        for _ in range(5):
            target = self.directory / f"{uuid4().hex}{clean_suffix}"
            try:
                destination = target.open("xb")
                with suppress(OSError):
                    target.chmod(0o600)
                return target, destination
            except FileExistsError:
                continue
        raise FileExistsError("No se pudo reservar un nombre único para el archivo.")


def _safe_original_filename(filename: str) -> str:
    # Path.name no interpreta separadores de Windows cuando el servidor corre en
    # POSIX, por eso ambos tipos se normalizan explícitamente.
    candidate = filename.replace("\\", "/").rsplit("/", 1)[-1]
    candidate = _FILENAME_CONTROL_CHARS.sub("_", candidate).strip()
    if not candidate or candidate in {".", ".."}:
        raise InvalidFilenameError("El nombre del archivo no es válido.")
    if len(candidate) > 255:
        raise InvalidFilenameError("El nombre del archivo es demasiado largo.")
    return candidate


def _is_probably_binary(probe: bytes) -> bool:
    if not probe:
        return False
    if b"\x00" in probe:
        return True
    disallowed_controls = sum(1 for byte in probe if byte < 32 and byte not in (9, 10, 12, 13))
    return disallowed_controls >= 4 and disallowed_controls / len(probe) > 0.05
