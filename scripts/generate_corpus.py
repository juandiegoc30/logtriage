#!/usr/bin/env python3
"""
Generador reproducible del corpus ampliado de validación para el TFM
"Desarrollo de una herramienta local para la interpretación de logs de
seguridad en aplicaciones web".

Genera:
  - samples/corpus_validacion.log        (366 líneas, formatos mixtos)
  - samples/corpus_ground_truth.csv      (etiqueta por línea: familia esperada o benign)

Características:
  - Semilla fija (reproducible).
  - IPs exclusivamente de rangos reservados para documentación
    (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
  - Mayoría de tráfico benigno para poder medir falsos positivos.
  - Ataques por familia: SQLi, XSS, path traversal, fuerza bruta,
    acceso sospechoso y reconocimiento automatizado, errores 5xx, alertas WAF.
  - Variantes ofuscadas (codificación URL simple y doble, y mayúsculas mixtas)
    marcadas como "obfuscated=1" para analizar cobertura por separado.
"""

import csv
import random
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

random.seed(2026)

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
OUT_LOG = REPOSITORY_ROOT / "samples" / "corpus_validacion.log"
OUT_GT = REPOSITORY_ROOT / "samples" / "corpus_ground_truth.csv"

BENIGN_IPS = [f"192.0.2.{i}" for i in range(10, 60)]
ATTACK_IPS = [f"203.0.113.{i}" for i in range(5, 40)]
SCAN_IP = "198.51.100.77"
BRUTE_IP = "198.51.100.88"

UAS_BENIGN = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
]
UA_SCANNER = "sqlmap/1.8.5#stable (https://sqlmap.org)"
UA_BOT = "python-requests/2.31.0"

BENIGN_PATHS = [
    ("GET", "/", 200),
    ("GET", "/index.php", 200),
    ("GET", "/productos", 200),
    ("GET", "/productos?id=42", 200),
    ("GET", "/css/estilos.css", 200),
    ("GET", "/js/app.js", 200),
    ("GET", "/img/logo.png", 200),
    ("POST", "/carrito/agregar", 302),
    ("GET", "/contacto", 200),
    ("POST", "/contacto/enviar", 200),
    ("GET", "/blog/articulo-10", 200),
    ("GET", "/api/v1/catalogo?page=2", 200),
    ("GET", "/favicon.ico", 200),
    ("GET", "/buscar?q=zapatos+deportivos", 200),
    ("GET", "/perfil", 200),
]

SQLI = [
    ("/productos?id=1%20UNION%20SELECT%20username,password%20FROM%20users", 0),
    ("/productos?id=1'%20OR%20'1'='1", 0),
    ("/login?user=admin'--&pass=x", 0),
    ("/api/v1/item?id=1;SELECT%20SLEEP(5)--", 0),
    ("/buscar?q=1%27%20AND%201=1%20UNION%20SELECT%20NULL,table_name%20FROM%20information_schema.tables--", 0),
    ("/productos?id=1%2520UNION%2520SELECT%2520NULL--", 1),  # doble codificación
    ("/productos?id=1%20UnIoN%2FsElEcT%20version()", 1),  # mayúsculas mixtas
    ("/api/v1/item?id=1%20OR%201=1", 0),
]
XSS = [
    ("/buscar?q=%3Cscript%3Ealert(1)%3C/script%3E", 0),
    ("/comentario?texto=%3Cimg%20src=x%20onerror=alert(document.cookie)%3E", 0),
    ("/perfil?nombre=%3Csvg/onload=alert(1)%3E", 0),
    ("/buscar?q=javascript:alert(String.fromCharCode(88,83,83))", 0),
    ("/buscar?q=%253Cscript%253Ealert(1)%253C%252Fscript%253E", 1),  # doble codificación
    ("/comentario?texto=%3CScRiPt%3Ealert(1)%3C%2FScRiPt%3E", 1),
]
TRAVERSAL = [
    ("/descargas?file=../../../../etc/passwd", 0),
    ("/descargas?file=..%2F..%2F..%2Fetc%2Fshadow", 0),
    ("/static?path=..\\..\\windows\\win.ini", 0),
    ("/descargas?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd", 0),
    ("/descargas?file=%252e%252e%252fetc%252fpasswd", 1),  # doble codificación
]
SCAN_PATHS = [
    "/wp-admin/",
    "/phpmyadmin/",
    "/.env",
    "/.git/config",
    "/backup.zip",
    "/admin/login.php",
    "/config.php.bak",
    "/server-status",
    "/xmlrpc.php",
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
]

start = datetime(2026, 6, 15, 9, 0, 0)
lines = []  # (texto, familia, ofuscado)


def apache(ip, method, path, status, ua, dt, size=None):
    size = size if size is not None else random.randint(200, 15000)
    ts = dt.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'


def laravel(level, msg, dt):
    ts = dt.strftime("%Y-%m-%d %H:%M:%S")
    return f"[{ts}] production.{level}: {msg}"


def authlog(msg, dt):
    ts = dt.strftime("%b %d %H:%M:%S")
    return f"{ts} webserver sshd[{random.randint(1000, 9999)}]: {msg}"


def waf(ip, rule, path, dt):
    ts = dt.strftime("%Y-%m-%d %H:%M:%S")
    return f"{ts} WAF ALERT client={ip} rule={rule} uri={path} action=blocked"


t = start
# --- tráfico benigno base (300 líneas web_access) ---
for _ in range(300):
    t += timedelta(seconds=random.randint(2, 40))
    ip = random.choice(BENIGN_IPS)
    m, p, s = random.choice(BENIGN_PATHS)
    lines.append((apache(ip, m, p, s, random.choice(UAS_BENIGN), t), "benign", 0))

# --- benigno "difícil" (para medir FP): textos legítimos con subcadenas ---
t += timedelta(minutes=1)
hard_benign = [
    "/blog/como-usar-select-en-sql",
    "/productos?nombre=script+de+cine",
    "/buscar?q=union+europea",
    "/archivo/notas..2024.txt",
    "/buscar?q=manual+onload+html",
]
for p in hard_benign:
    t += timedelta(seconds=random.randint(5, 30))
    lines.append((apache(random.choice(BENIGN_IPS), "GET", p, 200, random.choice(UAS_BENIGN), t), "benign", 0))

# --- SQL injection ---
for p, obf in SQLI:
    t += timedelta(seconds=random.randint(3, 20))
    st = random.choice([200, 500, 500, 403])
    lines.append((apache(random.choice(ATTACK_IPS), "GET", p, st, UA_SCANNER, t), "sql_injection", obf))
# error SQL en Laravel asociado
t += timedelta(seconds=4)
lines.append(
    (
        laravel(
            "ERROR",
            "SQLSTATE[42000]: Syntax error or access violation: 1064 near 'UNION SELECT' "
            "(SQL: select * from productos where id = 1 UNION SELECT ...)",
            t,
        ),
        "sql_injection",
        0,
    )
)

# --- XSS ---
for p, obf in XSS:
    t += timedelta(seconds=random.randint(3, 20))
    lines.append((apache(random.choice(ATTACK_IPS), "GET", p, random.choice([200, 403]), UA_BOT, t), "xss", obf))

# --- Path traversal ---
for p, obf in TRAVERSAL:
    t += timedelta(seconds=random.randint(3, 20))
    lines.append(
        (apache(random.choice(ATTACK_IPS), "GET", p, random.choice([404, 403, 200]), UA_BOT, t), "path_traversal", obf)
    )

# --- Fuerza bruta: 12 fallos SSH + 8 fallos web 401 en ventana corta ---
tb = t + timedelta(minutes=2)
for i in range(12):
    tb += timedelta(seconds=random.randint(5, 20))
    user = random.choice(["root", "admin", "test", "oracle"])
    lines.append(
        (
            authlog(f"Failed password for invalid user {user} from {BRUTE_IP} port {40000 + i} ssh2", tb),
            "brute_force",
            0,
        )
    )
for _ in range(8):
    tb += timedelta(seconds=random.randint(3, 15))
    lines.append((apache(BRUTE_IP, "POST", "/login", 401, UA_BOT, tb, 512), "brute_force", 0))

# --- Scanning / acceso sospechoso: ráfaga 404/403 ---
ts_ = tb + timedelta(minutes=3)
for p in SCAN_PATHS:
    ts_ += timedelta(seconds=random.randint(2, 8))
    lines.append((apache(SCAN_IP, "GET", p, random.choice([404, 404, 403]), UA_BOT, ts_), "suspicious_access", 0))
# verbo inusual
ts_ += timedelta(seconds=10)
lines.append((apache(SCAN_IP, "TRACE", "/", 405, UA_BOT, ts_), "suspicious_access", 0))

# --- Errores 5xx repetidos ---
te = ts_ + timedelta(minutes=2)
for _ in range(6):
    te += timedelta(seconds=random.randint(10, 40))
    lines.append(
        (
            apache(random.choice(BENIGN_IPS), "GET", "/api/v1/pedidos", 500, random.choice(UAS_BENIGN), te),
            "http_error",
            0,
        )
    )
te += timedelta(seconds=15)
lines.append(
    (
        laravel(
            "CRITICAL", "Uncaught exception 'PDOException' in /var/www/app/Http/Controllers/PedidoController.php:88", te
        ),
        "http_error",
        0,
    )
)

# --- Alertas WAF ---
tw = te + timedelta(minutes=1)
for rule, path in [
    ("941100-XSS", "/buscar?q=<script>"),
    ("942100-SQLI", "/productos?id=1 OR 1=1"),
    ("930110-LFI", "/descargas?file=../../etc/passwd"),
]:
    tw += timedelta(seconds=random.randint(5, 20))
    lines.append((waf(random.choice(ATTACK_IPS), rule, path, tw), "waf_alert", 0))

# mezclar el bloque benigno con los ataques puntuales conservando orden temporal aproximado:
# (los bloques secuenciales -fuerza bruta, scanning- se mantienen contiguos por diseño)
with OUT_LOG.open("w", encoding="utf-8") as f, OUT_GT.open("w", newline="", encoding="utf-8") as g:
    w = csv.writer(g)
    w.writerow(["line_number", "family", "obfuscated", "line"])
    for n, (text, fam, obf) in enumerate(lines, 1):
        f.write(text + "\n")
        w.writerow([n, fam, obf, text])

n_total = len(lines)
n_benign = sum(1 for _, f_, _ in lines if f_ == "benign")
print(f"Corpus generado: {n_total} líneas ({n_benign} benignas, {n_total - n_benign} maliciosas)")
print(Counter(f_ for _, f_, _ in lines))
