![Panel principal de LogTriage con el formulario de análisis y el historial de ejecuciones](docs/images/logtriage-dashboard.png)

# LogTriage

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21494879.svg)](https://doi.org/10.5281/zenodo.21494879)

LogTriage es una herramienta local para importar, normalizar y priorizar registros de log de aplicaciones e infraestructura. Conserva la trazabilidad hasta la línea original, identifica el formato de cada evento, aplica reglas heurísticas explicables y correlaciones temporales, y presenta los hallazgos en una interfaz orientada al análisis técnico inicial.

El proyecto forma parte del Trabajo Fin de Máster (TFM) **«Desarrollo de una herramienta local para la interpretación de logs de seguridad en aplicaciones web»**, realizado en el Máster Universitario en Ciberseguridad.

La aplicación no envía logs a servicios externos ni ejecuta el contenido encontrado en ellos. El procesamiento, la persistencia y la consulta ocurren en el equipo donde se despliega.

## Ficha académica

| Campo | Información |
|---|---|
| Universidad | Universidad Internacional de La Rioja |
| Escuela | Escuela Superior de Ingeniería y Tecnología |
| Titulación | Máster Universitario en Ciberseguridad |
| Tipo de trabajo | Desarrollo de software |
| Autor | Juan Diego Castellanos Donado |
| Director | Carlos Manuel Moreno Negrin |
| Palabras clave | análisis de logs, seguridad en aplicaciones web, detección heurística, eventos de seguridad y monitorización local |

## Planteamiento y justificación

El problema abordado es la dificultad que encuentran equipos técnicos con recursos limitados para interpretar con rapidez y consistencia logs de aplicaciones web. La revisión manual debe enfrentarse a cuatro obstáculos principales:

- un volumen elevado de eventos legítimos frente a una proporción reducida de señales relevantes;
- formatos y campos heterogéneos entre servidores web, aplicaciones, autenticación, WAF y plataformas cloud;
- dependencia de la experiencia individual para relacionar contenidos de solicitudes, respuestas y secuencias con hipótesis de ataque;
- coste operativo de desplegar una plataforma centralizada cuando solo se necesita una primera revisión local.

El proyecto se sitúa entre dos extremos: las plataformas SIEM y de observabilidad, que ofrecen ingesta y correlación a escala empresarial a costa de una infraestructura mayor, y las herramientas ligeras orientadas a un único caso de uso. La contribución propuesta es una solución intermedia, de ejecución local y bajo demanda, con resultados explicables y trazables para laboratorios, docencia, desarrollo, administración de sistemas y organizaciones con necesidades acotadas de análisis.

El enfoque toma como referencia las prácticas de gestión de logs de [NIST SP 800-92](https://doi.org/10.6028/NIST.SP.800-92), las recomendaciones de registro de eventos de la [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html), la categoría [A09:2021 de OWASP Top 10](https://owasp.org/Top10/2021/A09_2021-Security_Logging_and_Monitoring_Failures/) y el contexto de amenazas descrito por [ENISA Threat Landscape 2025](https://www.enisa.europa.eu/publications/enisa-threat-landscape-2025).

## Objetivos académicos

### Objetivo general

Desarrollar una herramienta de ejecución local para analizar e interpretar logs de seguridad de aplicaciones web, orientada a identificar y clasificar eventos potencialmente maliciosos y apoyar el triage técnico inicial.

### Objetivos específicos

1. Analizar estructuras de logs de seguridad de aplicaciones web e identificar los elementos relevantes para procesar sus eventos.
2. Diseñar un modelo de normalización que permita tratar de forma homogénea registros procedentes de fuentes diferentes.
3. Implementar mecanismos heurísticos para identificar y clasificar eventos potencialmente maliciosos.
4. Integrar mecanismos de interpretación técnica que ayuden a priorizar eventos durante el triage inicial.

Estos objetivos se materializan en un recorrido verificable:

1. recibir y almacenar un archivo de texto de forma segura;
2. detectar su formato dominante y el formato real de cada línea;
3. transformar las entradas reconocidas a un modelo común;
4. identificar indicadores compatibles con actividad sospechosa;
5. correlacionar eventos relacionados dentro de ventanas temporales;
6. priorizar los hallazgos por severidad y confianza;
7. explicar la evidencia y proponer una acción de revisión;
8. permitir consulta, filtrado y exportación del expediente.

LogTriage es una herramienta de apoyo al análisis. Un hallazgo indica compatibilidad con un patrón y no constituye confirmación automática de explotación.

## Terminología y criterios de interpretación

| Término | Significado en LogTriage |
|---|---|
| Línea original | Registro de entrada conservado sin alterar para mantener la trazabilidad. |
| Evento normalizado | Representación estructurada de una línea reconocida por un parser específico. |
| Coincidencia | Correspondencia entre un patrón declarativo y uno de los campos evaluados. |
| Hallazgo | Resultado persistido por una regla puntual o una correlación temporal. |
| Severidad | Prioridad operativa asignada al hallazgo según la regla, la puntuación y el contexto HTTP disponible. |
| Confianza | Estimación cualitativa de la especificidad de la coincidencia y de la calidad estructural del evento. |
| Cobertura de interpretación | Proporción de líneas reconocidas por parsers estructurados; no mide cobertura de amenazas. |

La severidad y la confianza son categorías heurísticas, no probabilidades calibradas. La puntuación facilita la priorización relativa dentro de una ejecución, pero no equivale a CVSS, riesgo empresarial ni probabilidad de compromiso. El analista debe contrastar cada hallazgo con la aplicación, la infraestructura y otras fuentes de evidencia.

## Metodología

El TFM sigue un enfoque incremental. Cada fase produce un artefacto revisable y mantiene una versión ejecutable del prototipo:

| Fase | Actividad | Resultado |
|---|---|---|
| Análisis del dominio | Revisión de logging, seguridad web, SIEM, parsing y reglas heurísticas | Estado del arte y delimitación del alcance |
| Requisitos | Definición de perfiles, casos de uso, requisitos y restricciones | Especificación funcional y no funcional |
| Diseño | Arquitectura modular, modelo de eventos, reglas y persistencia | Diseño técnico del prototipo |
| Implementación | Parser, normalizador, motor heurístico, correlación e interfaz | Prototipo local ejecutable |
| Validación | Pruebas unitarias, corpus controlado e integración HTTP | Evidencia de funcionamiento y limitaciones |
| Documentación | Redacción académica, anexos técnicos y documentación del repositorio | Material reproducible para la entrega y la defensa |

Los criterios de calidad transversales son mantener la suite de pruebas completa, acompañar cada regla con una descripción y una recomendación, evitar dependencias externas de red y conservar la separación de responsabilidades. La evaluación demuestra el funcionamiento dentro del corpus y los escenarios definidos; no pretende demostrar capacidad de detección universal.

## Usuarios y escenarios de uso

El sistema está dirigido a perfiles con conocimientos técnicos básicos o intermedios:

- un administrador de sistemas que revisa accesos anómalos, errores recurrentes o intentos de explotación;
- un desarrollador que relaciona errores de aplicación con rutas, parámetros o validaciones;
- un estudiante o analista en formación que conecta técnicas ofensivas con evidencia observable en logs.

Los tres perfiles comparten el mismo caso de uso principal: importar un archivo autorizado, revisar hallazgos priorizados y exportar los resultados para documentar la primera revisión.

## Estado actual

- Motor: `v1.0.0`.
- Aplicación web con renderizado en el servidor mediante FastAPI y Jinja.
- Persistencia local en SQLite.
- 12 formatos estructurados, un mecanismo de reserva `generic` y 14 escenarios de entrada verificados.
- 18 reglas puntuales, además de correlaciones temporales.
- 67 pruebas automatizadas superadas en la validación actual.
- Exportaciones JSON y CSV con datos sensibles conocidos enmascarados.
- Interfaz adaptable en español, sin dependencias visuales remotas.

## Decisión de idioma

El uso de idiomas está separado por responsabilidad:

- El código, los nombres de archivos, módulos, clases, funciones, variables, columnas e identificadores persistentes se mantienen en inglés. Esta convención conserva coherencia con Python, FastAPI, SQLite y el ecosistema técnico.
- La interfaz, los mensajes de validación, las explicaciones, las recomendaciones y la documentación dirigida al usuario se presentan en español, idioma principal del TFM.
- Los identificadores internos, como `web_access`, `aws_waf` o `detected_format`, no se traducen porque forman parte del contrato técnico y de los datos persistidos.

Esta combinación es deliberada y no representa una localización incompleta. La versión actual no habilita un selector EN/ES porque la internacionalización no forma parte del alcance funcional del TFM. Como evolución futura, las cadenas visibles pueden extraerse a catálogos Babel/gettext sin renombrar el dominio interno.

## Capacidades principales

- Ingesta por streaming con límite estricto de 50 MB.
- Archivos almacenados con UUID, creación exclusiva y permisos restrictivos cuando el sistema operativo lo permite.
- Hash SHA-256 incremental del archivo y de cada línea para trazabilidad.
- Rechazo y limpieza de cargas vacías, probablemente binarias o superiores al límite.
- Persistencia SQLite con estados `processing`, `completed` y `failed`.
- Transacción atómica para eventos y hallazgos, con rollback ante fallos.
- Migración aditiva e idempotente de bases creadas por versiones anteriores.
- Detección de archivos homogéneos o `mixed`; cada línea conserva su propio formato.
- Normalización de timestamps a UTC, IPv4/IPv6, usuario, método, ruta, query, protocolo, estado HTTP y User-Agent.
- Puntuación deduplicada por regla, severidad, confianza, evidencia, interpretación y recomendación.
- Correlación temporal de fuerza bruta, reconocimiento y errores 5xx repetidos.
- Filtros y paginación de hallazgos en el servidor.
- Exportación JSON/CSV con trazabilidad de eventos correlacionados.
- Política común de enmascaramiento de datos sensibles en vistas, errores y exportaciones.

## Trazabilidad de requisitos del TFM

La tabla relaciona los requisitos funcionales de la versión definitiva con su evidencia en el repositorio:

| Código | Requisito funcional | Evidencia actual | Estado |
|---|---|---|---|
| RF-01 | Importar archivos locales | `POST /upload` y `UploadStore` por streaming | Cumplido |
| RF-02 | Detectar el formato predominante | `detect_format_from_lines()` y clasificación `mixed` | Cumplido |
| RF-03 | Normalizar eventos en campos comunes | `NormalizedEvent`, `ParserRegistry` y `ParseContext` | Cumplido |
| RF-04 | Aplicar reglas heurísticas | `DEFAULT_RULES`, validación de regex y `detect_event()` | Cumplido |
| RF-05 | Clasificar criticidad y confianza | Score, severidad y confianza diferenciados | Cumplido |
| RF-06 | Generar explicación y recomendación | Evidencia, interpretación y acción sugerida por hallazgo | Cumplido |
| RF-07 | Filtrar y consultar hallazgos | Severidad, familia, confianza, IP y código HTTP, con paginación | Cumplido |
| RF-08 | Exportar resultados | `RunExportService` con enmascaramiento de datos sensibles en CSV y JSON | Cumplido |

| Código | Requisito no funcional | Evidencia actual |
|---|---|---|
| RNF-01 | Ejecución local | FastAPI, SQLite y recursos visuales locales, sin SaaS |
| RNF-02 | Trazabilidad | Hash de archivo/línea y relaciones entre ejecución, evidencia, evento, regla y hallazgo |
| RNF-03 | Extensibilidad | Parsers por estrategia, reglas declarativas y servicios inyectables |
| RNF-04 | Seguridad de datos | Enmascaramiento, almacenamiento con nombres opacos, autoescape, CSP y exportaciones protegidas |
| RNF-05 | Rendimiento moderado | Lectura por streaming, paginación y reducción de candidatos de correlación |
| RNF-06 | Explicabilidad | Núcleo determinista, evidencia revisable y ausencia de decisiones opacas |

## Formatos soportados

| Entrada | Formato interno | Cobertura principal |
|---|---|---|
| Apache access log | `web_access` | Common y combined, petición, estado, bytes, referer y User-Agent |
| Nginx access log | `web_access` | Common y combined con el mismo modelo normalizado |
| IIS W3C Extended | `iis_w3c` | Cabecera `#Fields:`, orden dinámico de columnas y metadatos |
| Laravel | `laravel` | Timestamp, nivel y campos HTTP/IP presentes en el mensaje |
| Syslog de autenticación | `auth` | Fallos de autenticación, usuario e IP de origen |
| ModSecurity/WAF textual | `waf` | Marcadores de regla, bloqueo, URI, estado e IP |
| AWS WAF NDJSON | `aws_waf` | Acción, regla terminante y objeto `httpRequest` |
| Cloudflare Logpush NDJSON | `cloudflare` | Campos `Client*`, respuesta `Edge*` y timestamps |
| Docker JSON file log | `docker_json` | Envoltorio de Docker y análisis recursivo del contenido interno |
| Kubernetes Audit NDJSON | `kubernetes_audit` | Usuario, IP, verbo, URI, estado y etapa |
| Kubernetes CRI | `kubernetes_cri` | Wrapper CRI, stream, fragmentos `P` y registros `F` |
| Elastic Common Schema | `ecs_json` | Campos ECS conocidos de HTTP, URL, origen y nivel |
| JSON genérico | `json` | Nombres alternativos explícitos de timestamp, IP, HTTP, usuario y mensaje |
| Texto sin estructura | `generic` | Conservación y análisis heurístico sin declararlo como interpretado estructuralmente |

El selector admite `.log`, `.txt`, `.json`, `.jsonl` y `.ndjson`. Los objetos JSON se procesan uno por línea. La especificación detallada y sus límites están en [Formatos soportados](docs/FORMATOS_SOPORTADOS.md).

## Corpus de evaluación

En este proyecto, un **corpus** es un conjunto controlado de registros de log que permite comprobar de forma repetible el parsing, la normalización y las reglas de detección. No es un conjunto de entrenamiento: LogTriage no entrena modelos ni aprende a partir de estos archivos. Cada resultado esperado se expresa mediante aserciones automatizadas para que una modificación del código no altere el comportamiento conocido sin ser detectada.

El repositorio contiene los siguientes recursos complementarios:

- `samples/sample_security_logs.log`: muestra principal para recorrer la aplicación desde la interfaz y observar eventos benignos y patrones sospechosos en un mismo análisis;
- `samples/sample_extended_formats.log`: muestra heterogénea para ejercitar formatos de infraestructura, cloud y contenedores;
- `samples/corpus_validacion.log`: corpus mixto reproducible de 366 líneas, con 305 líneas benignas y 61 líneas etiquetadas en siete familias de seguridad;
- `samples/corpus_ground_truth.csv`: verdad de referencia por número de línea, familia esperada y condición de ofuscación;
- `scripts/generate_corpus.py`: generador determinista del corpus, con semilla fija y direcciones reservadas para documentación;
- `scripts/calculate_metrics.py`: evaluación de precisión, exhaustividad y F1 por familia mediante una base SQLite temporal;
- `tests/fixtures/formats/`: casos aislados y reproducibles para Apache, Nginx, IIS, Laravel, autenticación, WAF, AWS WAF, Cloudflare, Docker, Kubernetes Audit, Kubernetes CRI, ECS, JSON genérico y entradas no estructuradas.

El corpus distribuido puede regenerarse y evaluarse desde la raíz del repositorio:

```bash
python scripts/generate_corpus.py
python scripts/calculate_metrics.py . samples/corpus_validacion.log samples/corpus_ground_truth.csv
```

Las pruebas añaden también casos negativos, límites de umbral, entradas malformadas, IPv6 y timestamps con zona horaria. Este corpus sirve para verificar regresiones y demostrar el funcionamiento dentro de los escenarios definidos; no es una muestra estadísticamente representativa del tráfico real y, por tanto, no permite estimar por sí solo tasas de precisión, cobertura o prevalencia de amenazas.

### Direcciones IP en los corpus y en logs reales

Las direcciones públicas de los archivos de ejemplo se representan con los bloques IPv4 reservados para documentación por [RFC 5737](https://doi.org/10.17487/RFC5737) —`192.0.2.0/24`, `198.51.100.0/24` y `203.0.113.0/24`— y con el prefijo IPv6 `2001:db8::/32` definido por [RFC 3849](https://doi.org/10.17487/RFC3849). Los escenarios que necesitan representar una red interna pueden usar rangos privados, como `10.0.0.0/8`. Ninguno de estos valores identifica un sistema público real; su uso permite conservar ejemplos técnicamente válidos de IPv4, IPv6 y topologías internas.

Durante el análisis, el parser valida y normaliza las direcciones IP para que puedan utilizarse en filtros, trazabilidad y correlaciones. **LogTriage no redacta ni anonimiza automáticamente las IP de un archivo real**, porque su conservación puede ser necesaria para relacionar eventos y revisar la evidencia. Por ello, una IP de origen puede aparecer en la base local, la interfaz y las exportaciones. La sanitización sí enmascara credenciales, tokens, cookies, correos, claves AWS y claves privadas conocidas.

Cuando una política de privacidad exija anonimización, las IP deben seudonimizarse antes de importar el archivo o mediante un proceso aprobado por la organización. Debe mantenerse el mismo valor seudónimo para una misma IP si se desea conservar la capacidad de correlación, además de proteger el acceso al equipo y establecer una política de retención.

## Detecciones

El catálogo actual contiene reglas explicables para:

- SQL injection: condiciones booleanas, `UNION SELECT`, temporización, metadatos y errores explícitos de base de datos;
- XSS: etiquetas activas, manejadores de eventos y esquema `javascript:`;
- path traversal y referencias a archivos sensibles;
- ejecución remota de comandos y expresiones JNDI compatibles con Log4Shell;
- SSRF hacia loopback, redes link-local y endpoints de metadatos cloud;
- inclusión local mediante wrappers de archivo o flujo;
- inyección CRLF en cabeceras HTTP;
- herramientas automatizadas, rutas sensibles y métodos HTTP inusuales;
- errores HTTP críticos y excepciones de aplicación;
- alertas y bloqueos de WAF.

Las correlaciones agrupan eventos dentro de una misma ejecución:

- fuerza bruta por repetición de fallos de autenticación;
- reconocimiento por múltiples rutas solicitadas desde una IP;
- ráfagas de errores HTTP 5xx.

Cada hallazgo incluye `rule_id`, familia, puntuación (`score`), severidad, confianza, evidencia con datos sensibles enmascarados, interpretación, recomendación y los eventos relacionados cuando se trata de una correlación.

## Arquitectura

```text
FastAPI + Jinja
      │
      ├── UploadStore ─────────────── validación y escritura segura por chunks
      │
      ├── AnalysisService ─────────── caso de uso y unidad de trabajo
      │      ├── ParserRegistry ───── estrategias seleccionadas por especificidad
      │      ├── Rule engine ──────── detecciones puntuales y puntuación
      │      ├── Correlation engine ─ ventanas temporales
      │      └── SQLite repository ── evidencia, eventos y estado atómico
      │
      └── RunExportService ────────── JSON/CSV con datos enmascarados
```

| Capa | Componentes | Responsabilidad |
|---|---|---|
| Presentación | `main.py`, `templates/`, `static/` | Rutas HTTP, vistas, validación, filtros, paginación y estados de error |
| Aplicación | `services.py` | Orquestación del análisis, transacciones y coordinación de dependencias |
| Dominio | `models.py`, `parsers.py`, `rules.py`, `analyzer.py`, `sanitizer.py` | Normalización, reglas, puntuación, correlación y protección de texto |
| Infraestructura | `database.py`, `uploads.py`, `exporters.py` | SQLite, almacenamiento y serialización de resultados |

`create_app()` permite inyectar una base de datos, un directorio de archivos cargados y servicios alternativos. Las pruebas usan esta composición para aislar completamente sus datos. `ParserRegistry` encapsula la selección de estrategias; los formatos con estado, como IIS y CRI, emplean un `ParseContext` por ejecución y no comparten estado global.

El diseño detallado, sus invariantes y puntos de extensión están en [Arquitectura](docs/ARQUITECTURA.md). La correspondencia con los requisitos funcionales del TFM está en el [Informe técnico](docs/INFORME_TECNICO.md).

## Flujo de análisis

1. `POST /upload` recibe el stream multipart.
2. `UploadStore` valida el nombre y el contenido mientras escribe a un archivo opaco.
3. Se calcula el hash y se toma una muestra de hasta 200 líneas para clasificar el archivo.
4. `AnalysisService` crea la ejecución en estado `processing`.
5. Cada línea se persiste como evidencia y se normaliza mediante `ParserRegistry`.
6. El motor aplica reglas puntuales y conserva candidatos mínimos para correlación.
7. Los hallazgos agregados registran todos sus `related_event_ids`.
8. Contadores, detecciones y estado `completed` se confirman juntos.
9. Si ocurre una excepción, la transacción revierte y la ejecución se marca `failed`.
10. La interfaz consulta el resumen y páginas de 50 hallazgos; las exportaciones reconstruyen el expediente.

## Interfaz de usuario

La interfaz prioriza la comprensión de la tarea y de los resultados:

- jerarquía visual clara y redacción directa en español;
- identidad gráfica propia y favicon local;
- paleta clara con fondo geométrico, paneles legibles y acento turquesa;
- cabecera fija al borde superior, compatible con `safe-area-inset-top`;
- navegación sin enlaces redundantes entre inicio y carga;
- formulario con flechas de `select` controladas y estados de foco visibles;
- resumen del caso con todos los elementos de `case-facts` en una sola fila horizontal;
- desplazamiento horizontal accesible para datos y tablas cuando el ancho no es suficiente;
- diseño adaptable, navegación por teclado, enlace para saltar al contenido y soporte de movimiento reducido;
- textos y controles asociados mediante labels y atributos ARIA;
- ausencia de recursos remotos: CSS, JavaScript, iconos y fuentes de sistema se resuelven localmente.

El endpoint `/health` es una comprobación técnica en JSON y no forma parte de la navegación.

## Rutas HTTP

| Método | Ruta | Uso |
|---|---|---|
| `GET` | `/` | Panel, carga y análisis recientes |
| `POST` | `/upload` | Carga y análisis de un archivo |
| `POST` | `/analyze-sample` | Análisis de la muestra incluida |
| `GET` | `/runs/{id}` | Resumen, filtros y hallazgos paginados |
| `GET` | `/runs/{id}/export.json` | Exportación JSON del análisis |
| `GET` | `/runs/{id}/export.csv` | Exportación CSV del análisis |
| `GET` | `/health` | Estado técnico de aplicación y SQLite en JSON |

Los errores solicitados desde navegador usan una plantilla coherente con la aplicación. Las solicitudes de API, `/health` y los endpoints de exportación conservan respuestas estructuradas.

## Instalación

Requiere Python 3.11 o superior.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

En Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Para desarrollar y ejecutar la suite:

```bash
pip install -r requirements-dev.txt
```

## Ejecución

```bash
python run.py
```

Abre [http://127.0.0.1:8000](http://127.0.0.1:8000). Desde el panel se puede seleccionar un archivo compatible o analizar la muestra incluida.

Durante desarrollo puede usarse recarga explícita:

```bash
uvicorn app.main:app --reload
```

## Validación

```bash
pytest -q
ruff check app tests scripts run.py
ruff format --check app tests scripts run.py
node --check app/static/app.js
python -m compileall -q app
```

La integración continua ejecuta estas comprobaciones con Python 3.11, 3.12 y 3.13. Un trabajo independiente audita `requirements.txt` contra vulnerabilidades conocidas mediante `pip-audit`.

La suite valida:

- parsers, normalización, selección por especificidad y archivos `mixed`;
- positivos, negativos, entradas malformadas, IPv6 y timestamps con zona;
- reglas, deduplicación de score y límites de correlación;
- sanitización, trazabilidad y protección contra fórmulas CSV;
- uploads vacíos, binarios, grandes, nombres hostiles y archivos repetidos;
- transacciones, rollback, migración y consistencia de métricas;
- rutas FastAPI, errores HTML/JSON, filtros, paginación y headers de seguridad;
- detalle del análisis y exportaciones JSON/CSV;
- carga completa de los 14 escenarios de formato documentados.

En la validación funcional se levantó una instancia HTTP aislada y temporal. Para cada formato se comprobó `POST /upload`, redirección, detalle del análisis, formato detectado, estado `completed` y ambas exportaciones. El resultado fue de **14/14 escenarios correctos** y **67/67 pruebas automatizadas superadas**.

## Estructura del repositorio

```text
logtriage/
├── .github/              # Integración continua y configuración de mantenimiento
├── app/
│   ├── analyzer.py       # Reglas puntuales, puntuación y correlaciones
│   ├── config.py         # Límites, versión, ventanas y umbrales
│   ├── database.py       # Esquema, migración, comandos y consultas SQLite
│   ├── exporters.py      # Exportación segura JSON/CSV
│   ├── main.py           # Composition root, rutas y manejo de errores
│   ├── models.py         # Modelos de dominio
│   ├── parsers.py        # ParserRegistry, contexto y normalizadores
│   ├── rules.py          # Catálogo declarativo de reglas
│   ├── sanitizer.py      # Política de enmascaramiento
│   ├── services.py       # Casos de uso y unidad de trabajo
│   ├── uploads.py        # Almacenamiento seguro de uploads
│   ├── static/           # CSS, JavaScript, logo y favicon locales
│   └── templates/        # UI Jinja y estados de error
├── data/                 # Base SQLite local en ejecución
├── docs/                 # Arquitectura, formatos e informe técnico
├── samples/              # Muestras incluidas
├── scripts/              # Generación del corpus y cálculo de métricas
├── tests/
│   └── fixtures/formats/ # Entradas reproducibles por formato
├── CITATION.cff          # Metadatos de citación del software
├── RELEASE_NOTES.md      # Notas de la versión 1.0.0
├── pyproject.toml        # Configuración de pytest y Ruff
├── requirements.txt
├── requirements-dev.txt
└── run.py
```

## Seguridad y modelo de confianza

- Los nombres originales nunca se usan como ruta de almacenamiento.
- La creación exclusiva y los UUID evitan sobrescrituras y colisiones previsibles.
- La evidencia cruda se conserva deliberadamente para trazabilidad; debe protegerse el directorio de trabajo y definirse una política de retención.
- Las vistas, los errores y las exportaciones enmascaran credenciales de query/JSON, Authorization, cookies, correos, claves AWS y claves privadas conocidas.
- Jinja mantiene autoescape y los logs nunca se insertan como HTML confiable.
- La aplicación añade CSP, `nosniff`, `DENY` para frames y `no-referrer`.
- CSV neutraliza valores interpretables como fórmulas y JSON no revela `stored_path`.
- La base SQLite y los uploads reciben permisos locales restrictivos cuando la plataforma lo permite.
- No existen llamadas a servicios externos, carga de recursos remotos ni ejecución del contenido de los logs.

La sanitización reduce la exposición accidental, pero no sustituye la clasificación de información sensible ni el control de acceso al equipo.

## Consideraciones éticas y uso responsable

Los logs pueden contener direcciones IP, usuarios, rutas internas, tokens, cookies, mensajes de error y otros datos personales o sensibles. Por este motivo:

- la herramienta debe utilizarse únicamente con registros propios, autorizados o generados en laboratorio;
- los ejemplos publicados deben evitar información real identificable y mantener datos sintéticos o previamente seudonimizados;
- los resultados no deben emplearse para atribuir un ataque a una persona u organización: proxies, VPN, NAT, botnets y sistemas comprometidos pueden distorsionar el origen;
- una ejecución sin hallazgos solo significa que las reglas activas no reconocieron patrones en los campos procesados;
- la evidencia cruda preservada para trazabilidad requiere una política explícita de acceso y retención.

La versión del TFM descarta la inteligencia artificial como núcleo de decisión. El motor es determinista y permite reconstruir por qué se produjo cada hallazgo. Una futura capa de IA debería ser auxiliar, preferentemente local, y no sustituir la evidencia, la regla aplicada ni la decisión del analista.

## Límites actuales

- No se leen archivos EVTX binarios; deben exportarse antes a JSON, XML o texto.
- No se expanden arrays raíz `Records[]` de CloudTrail.
- Los registros de auditoría de ModSecurity y las trazas de pila multilínea de Laravel se procesan línea a línea.
- Las correlaciones se realizan dentro de una ejecución y no cruzan archivos históricos.
- SQLite no está cifrado por defecto.
- El análisis se ejecuta fuera del event loop, pero sigue siendo síncrono por ejecución y no usa una cola de trabajos.
- Las exportaciones construyen la salida completa en memoria.
- La lista de candidatos de correlación puede crecer si una proporción elevada del archivo contiene eventos 4xx/5xx.
- Un análisis sin hallazgos no demuestra ausencia de actividad maliciosa.
- La herramienta no sustituye un SIEM, no monitoriza continuamente y no bloquea tráfico.

## Posibles líneas futuras

- catálogos de traducción y soporte EN/ES si el alcance evoluciona a una audiencia internacional;
- expansión de CloudTrail `Records[]` y entrada EVTX previamente normalizada;
- agrupación multilínea para ModSecurity y trazas de pila;
- correlación entre ejecuciones y perfiles históricos;
- exportaciones por streaming y correladores incrementales;
- cola local de trabajos para análisis concurrentes;
- cifrado de la base o integración con almacenamiento protegido;
- relación normalizada `detection_events` en lugar de una lista JSON de IDs.

## Referencias principales

1. Kent, K. y Souppaya, M. (2006). *Guide to Computer Security Log Management*. NIST Special Publication 800-92. https://doi.org/10.6028/NIST.SP.800-92
2. OWASP Foundation. *Logging Cheat Sheet*. OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
3. OWASP Foundation. (2021). *A09:2021 – Security Logging and Monitoring Failures*. OWASP Top 10:2021. https://owasp.org/Top10/2021/A09_2021-Security_Logging_and_Monitoring_Failures/
4. European Union Agency for Cybersecurity. (2025). *ENISA Threat Landscape 2025*. https://www.enisa.europa.eu/publications/enisa-threat-landscape-2025
5. Arkko, J., Cotton, M. y Vegoda, L. (2010). *IPv4 Address Blocks Reserved for Documentation*. RFC 5737. https://doi.org/10.17487/RFC5737
6. Huston, G., Lord, A. y Smith, P. (2004). *IPv6 Address Prefix Reserved for Documentation*. RFC 3849. https://doi.org/10.17487/RFC3849

## Licencia

LogTriage se distribuye bajo la [licencia MIT](LICENSE). Copyright © 2026 Juan Diego Castellanos Donado.

## Citación y preservación

La versión `1.0.0` se preserva en Zenodo con el DOI [10.5281/zenodo.21494879](https://doi.org/10.5281/zenodo.21494879). Este identificador corresponde a la instantánea del software empleada como resultado técnico del TFM. Los metadatos legibles por gestores bibliográficos y plataformas de desarrollo se encuentran en [`CITATION.cff`](CITATION.cff).

### APA 7

> Castellanos-Donado, J. D. (2026). *LogTriage: herramienta local para la interpretación de logs de seguridad en aplicaciones web* (versión 1.0.0) [Software]. Zenodo. https://doi.org/10.5281/zenodo.21494879

### IEEE

> J. D. Castellanos-Donado, “LogTriage: herramienta local para la interpretación de logs de seguridad en aplicaciones web,” versión 1.0.0, Zenodo, 2026. doi: 10.5281/zenodo.21494879.

### Vancouver

> Castellanos-Donado JD. LogTriage: herramienta local para la interpretación de logs de seguridad en aplicaciones web [software]. Versión 1.0.0. Zenodo; 2026. Disponible en: https://doi.org/10.5281/zenodo.21494879

### Chicago

> Castellanos-Donado, Juan Diego. *LogTriage: herramienta local para la interpretación de logs de seguridad en aplicaciones web*. Version 1.0.0. Zenodo, 2026. https://doi.org/10.5281/zenodo.21494879.

### BibTeX

```bibtex
@software{castellanos_donado_logtriage_2026,
  author    = {Castellanos-Donado, Juan Diego},
  title     = {{LogTriage}: herramienta local para la interpretación de logs de seguridad en aplicaciones web},
  version   = {1.0.0},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.21494879},
  url       = {https://doi.org/10.5281/zenodo.21494879}
}
```

Para citar resultados obtenidos con una versión diferente debe utilizarse el DOI específico de esa versión. El DOI de `1.0.0` identifica de forma permanente el código y los materiales archivados en este depósito.
