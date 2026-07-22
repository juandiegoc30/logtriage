# Informe técnico de LogTriage

## Correspondencia con requisitos del TFM

| Requisito | Implementación |
|---|---|
| RF-01 Importación local | `POST /upload`, copia por bloques mediante `UploadStore`, UUID, límite de tamaño y hash SHA-256. |
| RF-02 Detección de formato | `ParserRegistry`, evaluación mediante `probe()` por especificidad y clasificación homogénea o `mixed`. |
| RF-03 Normalización | `NormalizedEvent`, contexto explícito mediante `ParseContext` y tabla `events`. |
| RF-04 Reglas heurísticas | `DEFAULT_RULES`, expresiones regulares validadas y almacenadas en caché, y `detect_event()`. |
| RF-05 Criticidad y confianza | Puntuación deduplicada por regla, severidad `Baja/Media/Alta/Crítica` y confianza `Baja/Media/Alta`. |
| RF-06 Explicación | Persistencia de la evidencia, la interpretación con datos sensibles enmascarados y la recomendación en `detections`. |
| RF-07 Consulta | Resumen, filtros tipados y paginación en el servidor mediante `/runs/{id}`. |
| RF-08 Exportación | JSON/CSV con datos sensibles enmascarados, relaciones de eventos correlacionados y neutralización de fórmulas CSV. |

| Requisito no funcional | Implementación |
|---|---|
| RNF-01 Ejecución local | FastAPI, SQLite y recursos estáticos locales, sin dependencia de servicios externos. |
| RNF-02 Trazabilidad | Hash del archivo y de cada línea, evidencia original, evento normalizado, regla y `related_event_ids`. |
| RNF-03 Extensibilidad | Registro de parsers por estrategia, reglas declarativas y servicios inyectables. |
| RNF-04 Protección de datos | Nombres opacos, permisos restrictivos, autoescape, CSP y enmascaramiento en representaciones visibles. |
| RNF-05 Consistencia | Estados de ejecución, reversión transaccional, errores protegidos y migración aditiva de SQLite. |
| RNF-06 Explicabilidad | Reglas deterministas, evidencia revisable y recomendaciones asociadas a cada hallazgo. |

## Flujo de procesamiento

1. FastAPI entrega el flujo de entrada a `UploadStore` fuera del bucle de eventos.
2. El archivo se valida y almacena sin usar el nombre original como ruta.
3. `AnalysisService` detecta el perfil del archivo y crea una ejecución en estado `processing`.
4. Cada línea pasa por el registro de parsers con un contexto aislado.
5. La línea original y el evento normalizado se persisten dentro de una unidad de trabajo.
6. Se aplican reglas puntuales deduplicadas por `rule_id`.
7. Se conservan únicamente eventos candidatos para fuerza bruta, exploración de rutas y respuestas 5xx repetidas.
8. Se persisten detecciones puntuales y agregadas.
9. Métricas y estado `completed` se confirman en la misma transacción.
10. La interfaz consulta páginas de 50 hallazgos y permite exportar el expediente.

## Propiedades de corrección verificadas

- Las líneas genéricas no se contabilizan como interpretadas por el mero hecho de conservar `message`.
- `suspicious_lines` representa eventos únicos; `detection_count` representa hallazgos.
- Una misma regla aporta peso una sola vez por evento, aunque coincida en `path`, `query_string` y `message`.
- El umbral real de fuerza bruta es el configurado (cinco eventos).
- Un timestamp ausente excluye únicamente el evento afectado y no invalida las ventanas temporales restantes.
- Los desplazamientos horarios se normalizan a UTC antes de correlacionar.
- Las cadenas de consulta aplican una sola vez la semántica `+` → espacio.
- IPv4/IPv6 se validan; `-` y hostnames no se tratan como IP.
- Los errores SQL y los mensajes WAF se evalúan mediante patrones específicos para limitar coincidencias espurias.
- Filtros HTTP inválidos devuelven 422, no 500.

## Seguridad

- No existen llamadas externas, ejecución del contenido de los logs ni recursos remotos en la interfaz.
- Los nombres opacos y la creación exclusiva evitan la sobrescritura de archivos cargados.
- La interfaz usa autoescape, CSP, `nosniff`, `X-Frame-Options: DENY` y `no-referrer`.
- Se aplica una política común de enmascaramiento a credenciales en cadenas de consulta y JSON, cabeceras `Authorization`, cookies, correos electrónicos, claves AWS y claves privadas.
- Los errores persistidos y representados aplican la misma política de protección.
- CSV neutraliza valores interpretables como fórmula.
- JSON no revela la ruta absoluta almacenada.

La base conserva la evidencia original para mantener la trazabilidad. Esta decisión exige proteger el directorio local y establecer una política de retención; el enmascaramiento se aplica a vistas, interpretaciones y exportaciones, pero no modifica la fuente original.

## Validación automatizada

La suite incluye:

- casos reproducibles de Apache/Nginx, Cloudflare, AWS WAF, Kubernetes Audit/CRI, ECS, Docker e IIS;
- positivos, negativos, JSON malformado, IPv6 y formatos mixtos;
- equivalencia entre contenidos originales y codificados, y deduplicación de la puntuación;
- límites de umbral y ventana, y desplazamientos horarios;
- enmascaramiento de datos sensibles y neutralización de fórmulas CSV;
- reversión transaccional y estado `failed` con una base SQLite temporal;
- archivos vacíos, binarios o sobredimensionados, y nombres únicos;
- flujo FastAPI, errores HTML/JSON, filtros, exportaciones, cabeceras de seguridad y paginación.

Además de los casos de prueba, `samples/corpus_validacion.log` y `samples/corpus_ground_truth.csv` constituyen un corpus etiquetado independiente. `scripts/generate_corpus.py` permite reproducirlo con una semilla fija y `scripts/calculate_metrics.py` calcula precisión, exhaustividad y F1 mediante una base SQLite temporal, sin modificar la base operativa.

La suite contiene 67 pruebas automatizadas. Los resultados demuestran conformidad con los escenarios definidos, pero no permiten inferir tasas de precisión o exhaustividad sobre tráfico operativo no representado en el corpus.

Comandos de referencia:

```bash
pytest -q
ruff check app tests scripts run.py
ruff format --check app tests scripts run.py
node --check app/static/app.js
python -m compileall -q app
```

## Limitaciones

- No se expanden CloudTrail `Records[]`, archivos EVTX binarios ni registros de auditoría multilínea de ModSecurity.
- Laravel no agrupa trazas de pila multilínea.
- Las correlaciones no cruzan ejecuciones.
- SQLite no está cifrado.
- Las exportaciones construyen la salida completa en memoria.
- Una proporción elevada de eventos candidatos puede incrementar el uso de memoria durante la correlación, aunque el archivo principal se procese por streaming.
