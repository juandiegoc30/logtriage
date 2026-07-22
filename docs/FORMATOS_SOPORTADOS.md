# Formatos de log soportados

El motor selecciona el parser a partir de la evidencia estructural y de la especificidad de cada estrategia. El formato predominante del archivo se utiliza únicamente como criterio de desempate y no permite que un parser genérico sustituya a otro más preciso. Cuando dos o más formatos representan una proporción relevante de la muestra, la clasificación global devuelve `mixed`; cada línea conserva, no obstante, su propio `detected_format`.

## Formatos de línea

| Formato interno | Entrada | Campos normalizados principales |
|---|---|---|
| `web_access` | Apache/Nginx common o combined | timestamp, IP, usuario, petición, estado, bytes, referer y User-Agent |
| `laravel` | `[timestamp] entorno.NIVEL: mensaje` | timestamp, nivel y campos HTTP/IP presentes en el mensaje |
| `auth` | Syslog RFC 3164 de autenticación | timestamp, IP, usuario y mensaje de fallo |
| `waf` | ModSecurity/WAF textual con marcadores específicos | timestamp, IP, petición, URI, estado y nivel |
| `cloudflare` | Cloudflare Logpush NDJSON | campos `Client*`, respuesta `Edge*` y timestamp |
| `aws_waf` | AWS WAF NDJSON | `action`, regla terminante y objeto `httpRequest` |
| `kubernetes_audit` | Kubernetes Audit Event NDJSON | usuario, IP de origen, verbo, URI, estado y marca temporal de etapa |
| `ecs_json` | JSON compatible con campos ECS conocidos | `@timestamp`, `source.ip`, `http.*`, `url.*`, `user_agent.*` y `log.level` |
| `json` | Objeto JSON genérico | nombres alternativos explícitos de timestamp, IP, HTTP, URL, usuario, nivel y mensaje |
| `docker_json` | Docker JSON file log | timestamp y flujo del envoltorio, y campos del contenido interno |
| `kubernetes_cri` | CRI `timestamp stream F|P payload` | timestamp y flujo del envoltorio, y campos del contenido interno |
| `iis_w3c` | IIS W3C Extended | columnas declaradas en `#Fields:` |

Los arrays JSON, los objetos malformados y las líneas sin una estructura reconocible se clasifican como `generic`. Estas entradas conservan su contenido para la evaluación heurística y no interrumpen el análisis del resto del archivo.

## Contexto para IIS y CRI

IIS define las columnas del archivo en una línea `#Fields:`. Debe reutilizarse una instancia de `ParseContext` durante todo el recorrido:

```python
from app.parsers import ParseContext, parse_line

context = ParseContext()
events = [
    parse_line(line, number, detected_format, context=context)
    for number, line in enumerate(lines, start=1)
]
```

El contexto conserva asimismo los fragmentos CRI `P` hasta recibir el registro final `F`. La ausencia de estado global impide que dos análisis concurrentes compartan cabeceras o fragmentos.

## Normalización

- Las direcciones se validan con `ipaddress`; se admiten IPv4, IPv6, IPv4 con puerto e IPv6 entre corchetes.
- Los timestamps reconocidos se convierten a ISO 8601 UTC con sufijo `Z`. Los timestamps sin zona se interpretan como UTC.
- La codificación porcentual de la ruta se decodifica una vez. La cadena de consulta se decodifica una vez con semántica de formulario (`+` se interpreta como espacio).
- El parser conserva el texto original y su hash; la normalización no sustituye la evidencia de entrada.

## Límites conocidos

- El perfil predominante se calcula sobre las primeras 200 líneas; cada línea posterior selecciona su parser de forma independiente.
- JSON se admite como un objeto por línea (NDJSON). Un objeto JSON distribuido en varias líneas se clasifica como texto genérico.
- No se admite EVTX binario; debe exportarse previamente a JSON, XML o texto.
- IIS obtiene todos los campos solo cuando está presente `#Fields:`. Sin cabecera se realiza una extracción conservadora de timestamp, método, ruta e IP, sin inferir columnas ambiguas.
- Los objetos CloudTrail con un array raíz `Records` no se expanden en múltiples eventos.
- Los fragmentos CRI requieren reutilizar `ParseContext`; sin él cada llamada es deliberadamente independiente.
