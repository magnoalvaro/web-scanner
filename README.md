# Web Scanner
Herramienta de análisis de vulnerabilidades web desarrollada en Python con fines educativos de hacking ético.
Permite detectar 4 tipos de vulnerabilidades más comunes del OWASP Top 10 utilizando `httpx` de forma asícrona.

## Caracteristicas:
    - Detección de SQL Injection, XSS, directorios expuestos y Headers de seguridad faltantes.
    - Utiliza los payloads, directorios y headers más comunes.
    - Escaneo con `httpx` y `asyncio` para mayor velocidad.
    - Reporte final con severidad por hallazgo (ALTA / MEDIA / BAJA).

-----

## Requisitos:
    - Python 3.10+
    - httpx

    ```bash
    pip install httpx
    ```
-----

## Estructura del proyecto

```
web_scanner/
│
├── web_scanner.py
└── README.md
```

## Uso:
    ```bash
    python web_scanner.py <url>
    ```

## Ejemplos
    ```bash
    # Se necesita el URL completo (http:// o https://)
    python web_scanner.py http://ejemplo.com
    python web_scanner.py https://ejemplo.com
    python web_scanner.py https://ejemplo1.ejemplo2.com

    # Salida Esperada
    ```
    python3 web_scanner.py http://localhost
    ============================================================
     Objetivo : http://localhost
     Inicio   : 2026-59-03/23/26 02:59:09
    ============================================================
     Ejecutando módulos de análisis...
     [1/4] Probando SQL Injection...
     [2/4] Probando XSS reflejado...
     [3/4] Buscando directorios expuestos...
     [1/4] Verificando headers de seguridad...

    ============================================================
     REPORTE - http://testphp.vulnweb.com
    ============================================================

     [SQL Injection]
     [ALTA] Posible SQLi detectado con payload "'" → error: 'sql syntax'
     
     [XSS Reflejado]
     [ALTA] Payload reflejado en respuesta: <script>alert('xss')</script>
     
     [Directorio Expuesto]
     [MEDIA] Ruta accesible [200]: /admin
     [BAJA]  Ruta accesible [403]: /.git
     
     [Header Faltante]
     [BAJA] 'Content-Security-Policy' no presente
     [BAJA] 'X-Frame-Options' no presente
     
    ============================================================
     RESUMEN
    ============================================================
     ALTA   →  2 hallazgo(s)
     MEDIA  →  1 hallazgo(s)
     BAJA   →  3 hallazgo(s)
     ```

-----

## Conceptos aplicados

| Concepto | Descripción |
| --- | --- |
| `httpx.AsyncClient` | Cliente HTTP asíncrono para realizar requests |
| `asyncio.gather()` | Ejecución paralela de múltiples coroutines |
| `async/await` | Programación asíncrona en Python |
| `dataclasses` | Modelado de datos con `@dataclass` y type hints  
| `urljoin` | Construcción segura de URLs relativas
| Type Hints | Anotaciones de tipo para mayor legibilidad |
| Error-based SQLI | Detección de SQL Injection por mensajes de error |
| XSS reflejado | Detección de payloads reflejados en la respuesta |
| Banner grabbing | Lectura de respuestas HTTP para identificar servicios |
| Security headers | Verificación de headers de seguridad recomendados

-----

## Aviso Legal
Esta herramienta fue desarrollada **exclusivamente con fines educativos**. Utilizarla contra sistemas sin autorización expresa es **ilegal** y contrario a la ética profesional.
El autor no se responsabiliza por el uso indebido de este softwawre.

**Usá esta herramienta solo en:**
  - Tu propia red o máquina.
  - Entornos de laboratorios (VMs, HackTheBox, TryHackMe, etc).
  - Sistemas sobre los que tienes permiso explícito por escrito.

-----

## Autor

```
Nombre: Magno Álvaro
GitHub: https://github.com/magnoalvaro
LInkedIn: www.linkedin.com/in/álvaro-agustín-quispe-magno-888778313
```
