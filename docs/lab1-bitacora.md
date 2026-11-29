# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Alejandro Revilla Blanco
- **Repositorio:** https://github.com/pedromedinaps4-del/reportaudit-lab
- **Compañero revisor:** Víctor Hutsebaut (GitHub: `hutsebautvictor-star`) — https://github.com/hutsebautvictor-star/reportaudit-lab
- **SonarQube Cloud:** Organization Key `pedromedinaps4-del` · Project Key `pedromedinaps4-del_reportaudit-lab` · Automatic Analysis desactivado
- **Sistema operativo y versión de Python usados:** macOS (Apple Silicon, terminal nativa en lugar de WSL2), Python 3.12.16

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 41-42 | Inyección SQL: el nombre del cliente se concatena dentro del texto de la consulta, así que un apóstrofo cambia el significado de la orden SQL | Parámetro `cliente` de la URL `/reportes` (`servicio.py`, l. 41) | `cursor.execute(query)` (l. 42) |
| 2 | `convertir_a_pdf` | 50-51 | Inyección de comandos: el nombre de archivo se pega tal cual en un comando de la shell, así que con `;` o `&` un atacante puede añadir sus propios comandos | Parámetro `archivo` de la URL `/convertir` (`servicio.py`, l. 53) | `os.system(comando)` (l. 51) |
| 3 | `cargar_configuracion` | 33 | Deserialización YAML insegura: `yaml.load` con el Loader completo puede construir objetos de Python y ejecutar código si el YAML lo indica | Archivo `app/config.yaml` (`servicio.py`, l. 22-23) | `yaml.load(f, Loader=yaml.Loader)` (l. 33) |
| 4 | `hash_password_legacy` | 57 | Hash débil: MD5 es demasiado rápido y no usa sal, así que las contraseñas se pueden descifrar con fuerza bruta o tablas precalculadas | Parámetro `password` de la función | `hashlib.md5(...)` (l. 57) |
| 5 | Constantes del módulo | 21-22 | Secretos en el código: la clave de API y la contraseña SMTP están escritas en el código fuente de un repositorio público | — (no hay entrada: el valor está en el propio código) | `NOTIFICATION_API_KEY` y `SMTP_PASSWORD` subidas a Git |

**Síntoma observado (C.2):** `/reportes?cliente=o'brien_ltd` devuelve *Internal Server Error* y en la terminal aparece `sqlite3.OperationalError: near "brien_ltd": syntax error`.

**Impacto en el negocio:**

1. Un atacante podría leer los reportes de todos los clientes, no solo los suyos, o modificar y borrar la base de datos: se expondrían los datos financieros de auditoría de todos los clientes.
2. Un atacante podría ejecutar cualquier comando en el servidor: destruir la base de datos y los reportes, robar las credenciales o tomar el control de la máquina.
3. Quien consiga modificar el archivo de configuración podría ejecutar código en el servidor al arrancar: acceso total a la base de datos, robo de datos de clientes o sabotaje del servicio.
4. Si roban la base de datos, el atacante podría descifrar en poco tiempo las contraseñas de los clientes y usarlas en sus cuentas, aquí y en otros servicios donde las repitan.
5. Cualquier persona de internet puede ver la clave de API y la contraseña del correo y usarlas para enviar notificaciones o correos haciéndose pasar por ReportAudit. Borrarlas no basta, porque siguen en el historial de Git: hay que rotarlas.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✓ SQL Injection via URL query parameter (taint) | ✓ pythonsecurity:S3649 | ✓ SQL query built from user-controlled sources (l. 42) | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✓ Command Injection via URL query parameter (taint) | ✓ pythonsecurity:S2076 | ✓ Uncontrolled command line (l. 51) | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ python.lang.security.deserialization.avoid-pyyaml-load (l. 33) | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ python:S4790 (l. 57) | ✓ python:S4790 (l. 57) | ✓ python:S4790 | ✓ Use of a broken or weak cryptographic hashing algorithm on sensitive data (l. 57) | ✓ insecure-hash-algorithm-md5 + md5-used-as-password (l. 57) | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✗ (solo Clear-text logging of sensitive information, l. 62: el log imprimía parte de la clave) | ✗ | ✗ (escaneo de secretos sin hallazgos) |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ python:S2068 (l. 22) | ✓ python:S2068 + aviso de secreto SMTP a revocar (l. 22) | ✓ python:S2068 + secrets:S7552 | ✗ | ✗ | ✗ (escaneo de secretos sin hallazgos) |

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?

Ninguna herramienta detectó los seis hallazgos; el único que encontraron todas fue el hash MD5 (H4). Cada una ve cosas distintas: SonarQube en Connected Mode encontró las inyecciones (H1 y H2) pero no el YAML inseguro, y Semgrep encontró el YAML pero no las inyecciones. La clave de API (H5) no la detectó ninguna herramienta, solo la revisión manual. Por eso no se puede depender de una sola herramienta: hay que combinar varias (defensa en profundidad) y mantener la revisión humana, porque un escaneo limpio no demuestra que no haya fallos.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 (`flask==3.0.0`, `pyyaml==6.0.3`) |
| Componentes Python en el SBOM | 9 (blinker, click, colorama, flask, itsdangerous, jinja2, markupsafe, pyyaml, werkzeug) |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 1 componente de tipo `file` (el propio `requirements.txt`). No aparecen `github-action` porque el workflow aún no está fusionado en `main` |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-2g68-c3qc-8985 (CVE-2024-34069) | High | 3.0.3 | No: requiere el depurador interactivo de Werkzeug y ReportAudit arranca con `debug=False` (`app/servicio.py`, l. 64), así que la consola no existe | Actualizar con el PR de Dependabot (coste bajo; protege si alguien activa `debug=True`) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-q34m-jh98-gwm2 (CVE-2024-49767) | Medium | 3.0.6 | No: afecta al procesamiento de ficheros en formularios (multipart); ReportAudit solo lee parámetros de URL (`request.args`) en endpoints GET y no usa `request.form` ni `request.files` | Actualizar con el PR de Dependabot (coste bajo) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-f9vj-2wh5-fj8j (CVE-2024-49766) | Medium | 3.0.6 | No: solo afecta a `safe_join()` en Windows; ReportAudit se ejecuta en macOS y Linux (Ubuntu en GitHub Actions) y no usa `safe_join()` ni `send_from_directory()` | Actualizar con el PR de Dependabot (Werkzeug 3.1.9 corrige todo el grupo) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-hgf8-39gv-g3f2 (CVE-2025-66221) | Medium | 3.1.4 | No: solo afecta a `safe_join()` en Windows; ReportAudit se ejecuta en macOS y Linux (Ubuntu en GitHub Actions) y no usa `safe_join()` ni `send_from_directory()` | Actualizar con el PR de Dependabot (Werkzeug 3.1.9 corrige todo el grupo) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-87hc-h4r5-73f7 (CVE-2026-21860) | Medium | 3.1.5 | No: solo afecta a `safe_join()` en Windows; ReportAudit se ejecuta en macOS y Linux (Ubuntu en GitHub Actions) y no usa `safe_join()` ni `send_from_directory()` | Actualizar con el PR de Dependabot (Werkzeug 3.1.9 corrige todo el grupo) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-29vq-49wr-vm6x (CVE-2026-27199) | Medium | 3.1.6 | No: solo afecta a `safe_join()` en Windows; ReportAudit se ejecuta en macOS y Linux (Ubuntu en GitHub Actions) y no usa `safe_join()` ni `send_from_directory()` | Actualizar con el PR de Dependabot (Werkzeug 3.1.9 corrige todo el grupo) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-g6x2-hccm-hh4m (CVE-2026-102598) | Medium | 3.1.9 | No: solo afecta a `safe_join()` en Windows; ReportAudit se ejecuta en macOS y Linux (Ubuntu en GitHub Actions) y no usa `safe_join()` ni `send_from_directory()` | Actualizar con el PR de Dependabot (Werkzeug 3.1.9 corrige todo el grupo) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-h5c8-rqwp-cp95 (CVE-2024-22195) | Medium | 3.1.3 | No: afecta a plantillas Jinja2 (filtro `xmlattr` / sandbox); ReportAudit no renderiza plantillas, responde con `jsonify` (`app/servicio.py`, l. 43 y 58) y no hay `render_template` ni carpeta `templates/` | Actualizar con el PR de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-h75v-3vvj-5mfj (CVE-2024-34064) | Medium | 3.1.4 | No: afecta a plantillas Jinja2 (filtro `xmlattr` / sandbox); ReportAudit no renderiza plantillas, responde con `jsonify` (`app/servicio.py`, l. 43 y 58) y no hay `render_template` ni carpeta `templates/` | Actualizar con el PR de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-q2x7-8rv6-6q7h (CVE-2024-56326) | Medium | 3.1.5 | No: afecta a plantillas Jinja2 (filtro `xmlattr` / sandbox); ReportAudit no renderiza plantillas, responde con `jsonify` (`app/servicio.py`, l. 43 y 58) y no hay `render_template` ni carpeta `templates/` | Actualizar con el PR de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-cpwx-vrp4-4pq7 (CVE-2025-27516) | Medium | 3.1.6 | No: afecta a plantillas Jinja2 (filtro `xmlattr` / sandbox); ReportAudit no renderiza plantillas, responde con `jsonify` (`app/servicio.py`, l. 43 y 58) y no hay `render_template` ni carpeta `templates/` | Actualizar con el PR de Dependabot (coste bajo) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-gmj6-6f8f-6699 (CVE-2024-56201) | Medium | 3.1.5 | No: requiere que el atacante controle el nombre y el contenido de una plantilla Jinja2; ReportAudit no renderiza plantillas (responde con `jsonify`, sin `render_template` ni carpeta `templates/`) | Actualizar con el PR de Dependabot (coste bajo) |
| flask | 3.0.0 | Directa (`# via -r requirements.in`) | GHSA-68rp-wp8r-4726 (CVE-2026-27205) | Low | 3.1.3 | No: requiere usar el objeto `session` de Flask detrás de un proxy con caché; ReportAudit no usa `session` (`app/servicio.py` solo importa `Flask, jsonify, request`) | Actualizar con el PR de Dependabot (coste bajo) |

**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.

Sí coinciden: Dependabot abre 13 alertas en `requirements.txt` (7 de werkzeug 3.0.1, 5 de jinja2 3.1.2 y 1 de flask 3.0.0), las mismas 13 vulnerabilidades que Grype encuentra sobre el SBOM (y Trivy). Ejemplo analizado: alerta #3, GHSA-2g68-c3qc-8985 / CVE-2024-34069 en Werkzeug (High, CVSS 7.5, EPSS 5,35 %, versiones afectadas < 3.0.3, corregida en 3.0.3), marcada por Dependabot como *Transitive* y *Runtime dependency*. Diferencias de forma: Dependabot agrupa las alertas por paquete y propone directamente la versión que las corrige todas (Werkzeug ≥ 3.1.9, jinja2 ≥ 3.1.6, flask ≥ 3.1.3) en un PR (#19); Grype da una línea por vulnerabilidad con su versión corregida y una puntuación de riesgo. Solo flask es directa (`# via -r requirements.in`); werkzeug y jinja2 son transitivas (`# via flask`): 12 de las 13 vulnerabilidades vienen del iceberg.

**Documento VEX:** [`docs/evidencias/reportaudit.openvex.json`](evidencias/reportaudit.openvex.json) — CVE-2024-34069 en `pkg:pypi/werkzeug@3.0.1`, estado `not_affected` (`vulnerable_code_not_in_execute_path`): solo afecta al depurador interactivo de Werkzeug y ReportAudit arranca con `debug=False` (`app/servicio.py`, l. 64). Se actualiza igualmente con el PR de Dependabot.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 (3 blocking) | 0 (Passed) |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 (1 Critical, 3 High) | 0 (las 4 cerradas como Fixed) |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 (S3649, S2076, S4790, S2068, S7552, S4502) | 0 abiertas: 5 cerradas como Fixed; python:S4502 (CSRF, `app/servicio.py` l. 25) marcada como Accepted con justificación: API de solo lectura, todos los endpoints son GET y no hay cookies de sesión ni login |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 (100 % revisados) |
| Vulnerabilidades de Grype sobre el SBOM | 13 (1 High, 11 Medium, 1 Low: werkzeug 3.0.1, jinja2 3.1.2 y flask 3.0.0) | 0 (flask 3.1.3, jinja2 3.1.6, werkzeug 3.1.9); Trivy también 0 |
| Alertas abiertas de Dependabot | 13 | 0 (13 cerradas al fusionar el PR #19) |

---

## Preguntas de comprobación (Sección 7 de la guía)

1.
2.
3.
4.
5.
6.
7.
8.
9.
10.
11.
12.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 (plantilla en main) |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 (pipeline SonarQube Cloud + CodeQL) |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 (hook de Semgrep) |
| #4 | Enable Dependabot alerts and security updates | PR #17 (dependabot.yml) y primera alerta analizada (Parte I) |
| #5 | Remediate the findings of the security audit | PR #18 (corrección de H1–H6) |
| #6 | Upgrade the vulnerable dependencies | PR #19 de Dependabot (flask 3.1.3, jinja2 3.1.6, werkzeug 3.1.9) |
| #7 | Publish the audit log and the before/after evidence | PR de la Parte N (bitácora y evidencias) |
| #8 | Detect ReportAudit credentials in the whole Git history | PR #22 (regla propia y baseline de Gitleaks) |
| #9 | Make SCA and secret scanning required checks on main | |
| #10 | Publish a security policy and a private vulnerability reporting channel | |
| #11 | Release v1.0.0 with an SBOM and signed provenance | |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | |
| #13 | Build the CRA evidence index | |

---

## Bloque final — Publicar y demostrar (Partes O–T)

### O. Secretos en el historial (Gitleaks)

| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 (no leaks found) | — |
| Historial, reglas por defecto | `gitleaks git .` | 1 (`generic-api-key`: `NOTIFICATION_API_KEY`; `SMTP_PASSWORD` no se detecta) | 2f234fa (importación), `app/reporte_auditoria.py:21` |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 2 (`reportaudit-hardcoded-credential`: `NOTIFICATION_API_KEY` y `SMTP_PASSWORD`) | 2f234fa (importación), `app/reporte_auditoria.py:21` y `:22` |
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` | 0 (no leaks found; `dir app` con la regla también 0) | — (las 2 de 2f234fa quedan registradas en la baseline) |

¿Por qué el código actual está limpio y el historial no? ¿Qué medida de la Parte M cierra el riesgo
y cuál no lo cierra?

- **Código actual vs historial.** `gitleaks dir app` solo analiza los archivos tal como están ahora, y el código ya está corregido. `gitleaks git .` recorre todos los commits, y el commit de importación (2f234fa) sigue conteniendo la clave escrita: corregir el código creó un commit nuevo, pero no borró el antiguo.
- **Qué cierra el riesgo.** Lo cierra la rotación de las credenciales. El repositorio es público, así que cualquiera puede abrir el commit antiguo y copiar la clave. Quitar la línea del código no lo impide, y la clave copiada seguiría funcionando. Al rotarla, la clave antigua queda anulada y ya no sirve para nada.
- **`.gitleaksignore` vs desactivar la regla.** Cada línea de `.gitleaksignore` ignora solo un hallazgo concreto (commit, archivo, regla y línea) de una credencial ya rotada. La regla sigue activa: si mañana alguien escribe una clave nueva, Gitleaks la detecta. Si se desactivara la regla, no detectaría ninguna.

### P. Puertas obligatorias en main

| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | | |
| SAST - CodeQL | | |
| SCA - pip-audit | | |
| Secretos - Gitleaks | | |

### Q. Divulgación coordinada (simulacro)

- Informe recibido de (usuario de GitHub):
- Identificador del borrador de aviso (GHSA-…):
- Severidad y vector CVSS:
- CWE:
- Versiones afectadas / versión corregida:

### R. Versión 1.0.0 verificable

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo …` | |
| SBOM atestado | `gh attestation verify … --predicate-type https://cyclonedx.org/bom` | |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo …` | |

### S. Madurez (OpenSSF Scorecard)

| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | | |
| | | |
| | | |
| | | |
| | | |
| | | |

### T. Expediente de evidencias

Ver `docs/cra/expediente-evidencias.md`.

Compara el expediente con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora
existe de verdad, y cuál sigue sin existir?
