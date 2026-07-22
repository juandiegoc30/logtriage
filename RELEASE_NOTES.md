# LogTriage 1.0.0

Estado: versión preparada para publicación; todavía no etiquetada ni publicada como release.

## Alcance

LogTriage 1.0.0 proporciona análisis local y bajo demanda de logs de seguridad. La versión normaliza entradas heterogéneas, aplica reglas heurísticas explicables, correlaciona secuencias temporales y conserva la relación entre cada hallazgo y su evidencia original.

## Funcionalidad incluida

- 12 formatos estructurados, entrada genérica y detección de archivos mixtos;
- 18 reglas puntuales para patrones de ataque, errores y actividad automatizada;
- correlaciones de fuerza bruta, reconocimiento y ráfagas HTTP 5xx;
- persistencia SQLite con trazabilidad mediante SHA-256;
- filtros, paginación y exportaciones JSON/CSV con datos sensibles enmascarados;
- interfaz adaptable en español y procesamiento completamente local;
- corpus etiquetado reproducible, generador, cálculo de métricas y 14 escenarios de formato de extremo a extremo.

## Validación

- 67 pruebas automatizadas;
- análisis estático y formato mediante Ruff;
- validación sintáctica de JavaScript y compilación de módulos Python;
- integración continua prevista para Python 3.11, 3.12 y 3.13;
- auditoría automatizada de dependencias mediante `pip-audit`.

## Límites conocidos

- no procesa directamente archivos EVTX ni arrays raíz `Records[]` de CloudTrail;
- procesa línea a línea entradas multilínea de ModSecurity y Laravel;
- no correlaciona eventos entre ejecuciones diferentes;
- no cifra SQLite, no monitoriza en tiempo real y no sustituye un SIEM;
- un análisis sin hallazgos no demuestra ausencia de actividad maliciosa.

La lista completa de formatos, supuestos y limitaciones se mantiene en el README y en `docs/`.
