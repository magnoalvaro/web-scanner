#!/usr/bin/env python3

"""

Web Vulnerability Scanner - Herramienta de análisis de vulnerabilidades web desarrollada con fines educativos y éticos.
Detecta:
    -SQL Injection
    -XSS
    -Directorios expuestos
    -Headers de seguridad faltantes

Uso:
    python web_scanner.py <url>

Ejemplo:
    python web_scanner.py http://ejemplo.com
    python web_scanner.py https://ejemplo.com
    python web_scanner.py https://ejepmlo1.ejemplo2.com

Dependencias:
    pip install httpx

ADVERTENCIAS:
    Usar esta herramienta solo en sistemas propios o con permiso explícito.
    El escaneo no autorizado puede ser ilegal.

"""

import asyncio
import sys
import httpx
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urljoin, urlparse

TIMEOUT       = 10.0
MAX_REDIRECTS = 5
USER_AGENT    = "Mozilla/5.0 (Compatible; WebScanner/1.0; educational)"

SQLI_PAYLOADS = [
    "'",
    "\"",
    "'or '1'='1",
    "'or '1'=1-- -",
    "\"or  \"1\"=\"1"
]

SQLI_ERRORS = [
    "sql syntax",
    "mysql_fetch",
    "ora-01756",
    "unclosed quotation",
    "sqlite error",
    "pg_query",
    "syntax error",
    "sql error",
    "database error"
]

XSS_PAYLOADS = [
    "<script>alert(0)</script>",
    "<img src=x onerror=alert(0)",
    "'><script>alert(0)</script>",
    "\"><svg onerror=alert(0)>"
]

COMMON_DIRS = [
    "admin", "login", "dashboard", "backup", "config",
    "db", "database", "test", "dev", "api", "uploads",
    "files", "images", "static", "assets", "includes",
    ".git", ".env", "wp-admin", "phpmyadmin", "console" 
]

SECURITY_HEADERS = {
    "Strict-Transport-Security" : "Protege contra ataques de downgrade HTTPS",
    "X-Content-Type-Options"    : "Previene MIME-type sniffing",
    "X-Frame-Options"           : "Protege contra clickjacking",
    "Content-Security-Policy"   : "Previene XSS y otros ataques de inyección",
    "X-XSS-Protection"          : "Filtro XSS del navegador (legacy)",
    "Referrer-Policy"           : "Controla inforamción del referrer",
    "Permissions-Policy"        : "Controla acceso a APIs del navegador"
}

# Modulos de datos

@dataclass
class Vulnerability:
    tipo      : str
    severidad : str
    detalle   : str
    url       : str = ""

@dataclass
class ScanResult:
    target           : str
    inicio           : str = ""
    fin              : str = ""
    vulnerabilities : list[Vulnerability] = field(default_factory=list)
    
    def add(self, vuln: Vulnerability) -> None:
        self.vulnerabilities.append(vuln)

    def summary(self) -> dict:
        counts = {"ALTA": 0, "MEDIA": 0, "BAJA": 0, "INFO": 0}
        for v in self.vulnerabilities:
            counts[v.severidad] += 1
        return counts

# Modulos de detección

async def check_sqli(client: httpx.AsyncClient, url: str, result: ScanResult) -> None:
    """Detecta posibles vulnerabilidades de SQL Injection mediante error-based."""
    parsed = urlparse(url)
    if not parsed.query:
        return

    for payload in SQLI_PAYLOADS:
        injected_url = url + payload
        try:
            response = await client.get(injected_url)
            body = response.text.lower()

            for error in SQLI_ERRORS:
                if error in body:
                    result.add(Vulnerability(
                        tipo       = "SQL Injection",
                        severirdad = "ALTA",
                        detalle    = f"Posible SQLi detectado con payload '{payload}' -> error: '{error}'",
                        url        = injected_url
                    ))
                    return
        except httpx.RequestError:
            pass

async def check_xss(client: httpx.AsyncClient, url: str, result: ScanResult) -> None:
    """Detecta posibles vulnerabilidades XSS reflejado."""
    parsed = urlparse(url)
    if not parsed.query:
        return

    for payload in XSS_PAYLOADS:
        injected_url = url + payload
        try:
            response = await client.get(injected_url)
            if payload in response.text:
                result.add(Vulnerability(
                    tipo      = "XSS Reflejado",
                    severidad = "ALTA",
                    detalle   = f"Payload reflejado en respuesta: {payload[:50]}",
                    url       = injected_url
                ))
                return
        except httpx.RequestError:
            pass

async def check_directories(client: httpx.AsyncClient, base_url: str, result: ScanResult) -> None:
    """Busca directorios y archivos sensibles expuestos."""
    tasks = []

    async def probe(path: str) -> None:
        url = urljoin(base_url.rstrip("/") + "/", path)
        try:
            response = await client.get(url)
            if response.status_code in (200, 301, 302, 403):
                severidad = "MEDIA" if response.status_code != 403 else "BAJA"
                result.add(Vulnerability(
                    tipo      = "Directorio Expuesto",
                    severidad = severidad,
                    detalle   = f"Ruta accesible [{response.status_code}] /{path}",
                    url       = url
                ))
        except httpx.RequestError:
            pass

    tasks = [probe(path) for path in COMMON_DIRS]
    await asyncio.gather(*tasks)

async def check_headers(client: httpx.AsyncClient, url: str, result: ScanResult) -> None:
    """Verifica la presencia de headers de seguridad en la respuesta."""
    try:
        response = await client.get(url)
        for header, descripcion in SECURITY_HEADERS.items():
            if header.lower() not in [h.lower() for h in response.headers]:
                result.add(Vulnerability(
                    tipo      = "Header Faltante",
                    severidad = "BAJA",
                    detalle   = f"'{header}' no presente -> {descripcion}",
                    url       = url
                ))
    except httpx.RequestError as e:
        print(f"[!] Error al verificar headers: {e}")

async def scan(target: str) -> ScanResult:
    """Ejecuta todos los módulos de análisis sobre el objetivo."""
    result        = ScanResult(target=target)
    result.inicio = datetime.now().strftime("%Y-%M-%D %H:%M:%S")

    print("=" * 60)
    print(f" Objetivo : {target}")
    print(f" Inicio   : {result.inicio}")
    print("=" * 60)
    print(" Ejecutando módulos de análisis...")

    headers = {"User-Agent": USER_AGENT}

    async with httpx.AsyncClient(
        timeout       = TIMEOUT,
        max_redirects = MAX_REDIRECTS,
        headers       = headers,
        verify        = False,
    ) as client:
        print(" [1/4] Probando SQL Injection...")
        await check_sqli(client, target, result)

        print(" [2/4] Probando XSS reflejado...")
        await check_xss(client, target, result)

        print(" [3/4] Buscando directorios expuestos...")
        await check_directories(client, target, result)

        print(" [4/4] Verificando headers de seguridad...")
        await check_headers(client, target, result)

    result.fin = datetime.now().strftime("%Y-%M-%D %H:%M:%S")
    return result

def parse_args() -> str:
    """Valida y retorna la URL objetivo."""
    if len(sys.argv) != 2:
        print(f"Uso: python {sys.argv[0]} <url>")
        print(f"Ejemplo: python {sys.argv[0]} http://ejemplo.com")
        print(f"Ejemplo: python {sys.argv[0]} https://ejemplo.com")
        print(f"Ejemplo: python {sys.argv[0]} https://ejemplo1.ejemplo2.com")
        sys.exit(1)

    url = sys.argv[1]
    if not url.startswith(("http://", "https://")):
        print("[!] La URL debe comenzar con http:// o https://")
        sys.exit(1)

    return url

SEVERIDAD_COLOR = {
    "ALTA"  : "\033[91m",
    "MEDIA" : "\033[93m",
    "BAJA"  : "\033[94m",
    "INFO"  : "\033[92m"
}
RESET = "\033[0m"

def print_report(result: ScanResult) -> None:
    """Imprime el reporte final con todas las vulnerabilidades encontradas."""
    summary = result.summary()

    print("\n" + "=" * 60)
    print(f" REPORTE - {result.target}")
    print(f" Inicio : {result.inicio}")
    print(f" Fin    : {result.fin}")
    print(f"=" * 60)

    if not result.vulnerabilities:
        print("\n [+] No se encontraron vulnerabilidades.\n")
    else:
        tipos = {}
        for v in result.vulnerabilities:
            tipos.setdefault(v.tipo, []).append(v)

        for tipo, vulns in tipos.items():
            print(f"\n [{tipo}]")
            for v in vulns:
                color = SEVERIDAD_COLOR.get(v.severidad, "")
                print(f" {color}[{v.severidad}]{RESET} {v.detalle}")
                if v.url and v.url != result.target:
                    print(f" URL: {v.url}")

    print("\n" + "=" * 60)
    print(" RESUMEN")
    print("=" * 60)
    for severidad, count in summary.items():
        if count > 0:
            color = SEVERIDAD_COLOR.get(severidad, "")
            print(f" {color}{severidad:5}{RESET} -> {count} hallazgo(s)")
    print("=" * 60 + "\n")

if __name__ == '__main__':
    target = parse_args()
    result = asyncio.run(scan(target))
    print_report(result)
