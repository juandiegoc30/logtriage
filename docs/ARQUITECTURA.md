# Arquitectura de LogTriage

## Objetivos

La arquitectura se orienta a cuatro propiedades: operación local, trazabilidad desde el hallazgo hasta la línea original, extensibilidad de formatos y reglas, y consistencia transaccional ante fallos durante el procesamiento de archivos.

## Capas y responsabilidades

| Capa | Módulos | Responsabilidad |
|---|---|---|
| Presentación | `main.py`, `templates/`, `static/` | Exponer rutas HTTP, componer dependencias, validar parámetros de consulta y representar resultados y errores. |
| Aplicación | `services.py` | Orquestar una ejecución, delimitar la transacción y coordinar parsing, reglas, correlación y persistencia. |
| Dominio | `models.py`, `parsers.py`, `rules.py`, `analyzer.py`, `sanitizer.py` | Normalizar eventos, evaluar patrones, calcular puntuación y confianza, y proteger texto no confiable. |
| Infraestructura | `database.py`, `uploads.py`, `exporters.py` | SQLite, almacenamiento de archivos y serialización de resultados. |

`create_app()` y `AnalysisService(db_path=...)` constituyen los puntos de inyección utilizados por la suite para aislar la base de datos y el almacenamiento de archivos sin modificar estado global.

## Flujo de una ejecución

1. `UploadStore` valida el nombre, copia el contenido por bloques a una ruta identificada mediante UUID y calcula su tamaño y hash SHA-256.
2. `AnalysisService` toma una muestra para determinar `detected_format` y crea la ejecución en estado `processing`.
3. El archivo se recorre línea a línea con un `ParseContext` exclusivo.
4. `ParserRegistry` consulta estrategias y elige la de mayor confianza/especificidad.
5. La línea cruda y el evento normalizado se insertan dentro de una única transacción.
6. El motor agrupa las coincidencias por familia; cada `rule_id` aporta peso una sola vez.
7. Solo eventos candidatos se retienen para las correlaciones temporales.
8. Los hallazgos agregados guardan todos sus `related_event_ids`.
9. Datos, contadores y estado `completed` se confirman juntos.
10. Ante una excepción, la transacción revierte y la ejecución se marca como `failed` en una transacción independiente.

## Invariantes

- `parsed_lines` solo cuenta parsers estructurados; el fallback `generic` no aumenta cobertura.
- `suspicious_lines` cuenta eventos únicos y nunca puede superar `total_lines`.
- `detection_count` cuenta hallazgos puntuales y agregados; puede ser mayor que `suspicious_lines`.
- Una regla pesa una vez por evento aunque coincida en query, ruta y mensaje.
- Las correlaciones con ventana excluyen eventos sin timestamp; nunca desactivan la ventana del resto.
- Timestamps con offset se convierten a UTC antes de correlacionar.
- Las interpretaciones, los errores y las exportaciones aplican la misma política de enmascaramiento.

## Registro de parsers

Cada estrategia implementa `probe()` y `parse()` y declara una prioridad. El registro ordena por:

1. confianza devuelta por `probe()`;
2. especificidad/prioridad del parser;
3. formato preferido solo como desempate;
4. orden estable de registro.

Este orden evita que un parser genérico de WAF clasifique una línea que presenta evidencia estructural más específica de Apache, Laravel o JSON. Los formatos dependientes del contexto utilizan `ParseContext` y no comparten estado global.

Para añadir un formato:

1. Implementa una estrategia que degrade a `None` si la estructura no es válida.
2. Normaliza únicamente campos explícitos; evita inferencias ambiguas.
3. Regístrala en `PARSER_REGISTRY` con una prioridad acorde a su especificidad.
4. Añade casos reproducibles positivos, negativos y malformados, además de una prueba de detección mixta.
5. Documenta los nombres de campo alternativos y los límites en `FORMATOS_SOPORTADOS.md`.

## Reglas y puntuación

Las reglas son datos inmutables (`Rule`) con familia, campos objetivo, patrones, peso, severidad y confianza de base, y recomendación. Las expresiones regulares se validan y almacenan en caché antes de su uso repetido. El motor conserva una evidencia breve con datos sensibles enmascarados, selecciona como primaria la regla de mayor peso y agrega recomendaciones sin duplicados.

La puntuación es una medida ordinal de priorización interna. No representa una probabilidad estadística, una valoración CVSS ni una estimación cuantitativa de riesgo. La confianza expresa de forma cualitativa la especificidad de la coincidencia y puede reducirse cuando la línea carece de una estructura reconocida.

Las correlaciones son funciones puras sobre pares `(event_id, NormalizedEvent)`. Los umbrales y ventanas viven en `config.py`.

## Persistencia

`init_db()` crea el esquema y aplica migraciones aditivas idempotentes. `PRAGMA user_version` registra la versión, `foreign_keys` conserva integridad y `busy_timeout` reduce fallos por contención local.

Estados permitidos de facto:

```text
processing ── éxito ──> completed
     │
     └── error ───────> failed
```

Las instalaciones anteriores reciben `status`, `error_message` y `detection_count` sin recrear la base. Las ejecuciones históricas conservan el valor previo de `suspicious_lines`; la semántica de eventos únicos solo está garantizada para ejecuciones creadas con la versión actual.

## Seguridad

- Los nombres originales nunca se usan como ruta de almacenamiento.
- La base de datos, los archivos cargados y sus directorios se crean con permisos locales restrictivos cuando el sistema operativo los admite.
- La creación `xb` y UUID evitan sobrescritura y carreras de nombre.
- Vacíos, binarios probables y archivos por encima del límite se rechazan y limpian.
- CSP, `nosniff`, `X-Frame-Options: DENY` y `no-referrer` reducen la superficie de exposición de la interfaz local.
- Jinja mantiene autoescape; los logs nunca se insertan como HTML confiable.
- CSV neutraliza prefijos interpretables como fórmulas y JSON excluye `stored_path`.
- La línea original se conserva para garantizar la trazabilidad; las representaciones visibles aplican enmascaramiento de datos sensibles conocidos.

## Escalabilidad y límites

El archivo no se carga completo en memoria. La correlación solo conserva eventos candidatos y excluye la copia de la línea original, aunque su consumo puede crecer si una proporción elevada de las entradas corresponde a respuestas 4xx o 5xx. Las consultas de la interfaz están paginadas; las exportaciones construyen todavía la salida completa en memoria.

Las extensiones previstas incluyen correladores incrementales, exportaciones por streaming, una cola local de trabajos y una tabla relacional `detection_events` en sustitución de la lista JSON de identificadores.
