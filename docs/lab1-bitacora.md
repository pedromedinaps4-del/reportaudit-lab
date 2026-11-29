# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Pedro Jesús Medina Melenchón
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

1. **Qué vive dónde.** En mi equipo (macOS en lugar de Windows + WSL2) viven el código clonado, el entorno virtual `venv`, el editor con SonarQube for IDE y las herramientas verificadas de `tools/` (Syft, Grype, Trivy, Gitleaks), además del hook de Semgrep. En GitHub viven el repositorio público, los Issues y PRs, la protección de `main`, el pipeline de Actions (SonarQube Cloud, CodeQL, pip-audit, Gitleaks), Dependabot y la Release v1.0.0 con sus firmas. SonarQube Cloud no se ejecuta en mi equipo: analiza en la nube desde el pipeline. La guía trabaja en Ubuntu porque es un sistema Unix como el del pipeline (`ubuntu-latest`); macOS también es Unix, así que los comandos son los mismos salvo detalles como `sed -i ''` o `shasum -a 256`.
2. **Directa vs transitiva.** Una dependencia directa es la que pido yo; una transitiva la trae otra dependencia. En `requirements.txt`, `flask` aparece con `# via -r requirements.in` (directa), mientras que `werkzeug` y `jinja2` aparecen con `# via flask` (transitivas): yo nunca las pedí, pero se instalan y forman parte del producto, y el SBOM las lista igual. Por eso una vulnerabilidad de werkzeug me afectaba aunque no la hubiera instalado yo: 12 de las 13 vulnerabilidades del triage venían de dependencias transitivas.
3. **Source y sink.** El source es el punto por donde entra un dato controlado por el usuario; el sink, el punto donde ese dato puede hacer daño si llega sin validar. Ejemplo real: el parámetro `cliente` entra por la URL en `app/servicio.py` (`request.args.get("cliente")`, source), se pasa a `buscar_reportes_cliente()` y acaba en `cursor.execute()` de `app/reporte_auditoria.py` (sink), concatenado dentro del SQL.
4. **o'brien_ltd.** El apóstrofo de `o'brien_ltd` cerraba antes de tiempo la cadena de texto de la consulta (`WHERE cliente = 'o'brien_ltd'`), así que el SQL quedaba mal formado y la base de datos devolvía un error (HTTP 500). Eso demuestra la inyección: si un simple apóstrofo cambia la estructura de la consulta, el usuario puede escribir SQL dentro de ella (por ejemplo `x' OR '1'='1` para ver los reportes de todos los clientes).
5. **Semgrep frente a SonarQube Cloud y CodeQL.** El hook de Semgrep actúa antes de que exista el commit, en mi equipo: el fallo nunca llega al historial ni al servidor, y el aviso es inmediato. SonarQube Cloud y CodeQL actúan después, en el PR. Pero el hook solo no basta: se puede saltar con `git commit --no-verify` y no protege a quien no tenga pre-commit instalado. Por eso hacen falta también los checks obligatorios del pipeline, que nadie se puede saltar.
6. **No detectaron lo mismo.** No es un error de ninguna herramienta: ninguna detectó los seis hallazgos (matriz de detección) porque cada una usa reglas y técnicas distintas. SonarQube en Connected Mode y CodeQL siguen el flujo de datos (taint) y encontraron las inyecciones H1 y H2; Semgrep busca patrones y encontró el YAML inseguro (H3) que los otros no vieron; Trivy solo reconoce formatos de secretos de proveedores conocidos, así que no vio H5 ni H6. La conclusión es combinar herramientas y mantener la revisión humana.
7. **Alertas que no se cierran entre sí.** CodeQL analiza mi código (SAST) y Dependabot mis dependencias (SCA). Mi PR #18 corrigió el código pero no cambió ninguna versión de `requirements.txt`, así que las alertas de Dependabot seguían abiertas. El PR #19 de Dependabot cambió versiones pero ningún archivo de `app/`, así que no podía cerrar las alertas de CodeQL. Cada alerta se cierra cuando se corrige lo que su herramienta analiza.
8. **Borrar el secreto frente a corregir el problema.** Borrar la clave del código crea un commit nuevo, pero los antiguos siguen en el historial, en cada clon y en cada fork (Gitleaks la sigue encontrando en 2f234fa). Corregirlo de verdad es rotar la credencial: anular la antigua y emitir una nueva, para que la copia expuesta ya no sirva.
9. **VEX frente a «ignorar la alerta».** El VEX deja por escrito, en un formato estándar que otros pueden leer y comprobar, por qué una vulnerabilidad no afecta al producto. Ignorar la alerta no deja ese motivo registrado en ningún sitio. Mi VEX declara CVE-2024-34069 (werkzeug 3.0.1) como `not_affected` con justificación `vulnerable_code_not_in_execute_path`: solo afecta al depurador interactivo de Werkzeug y ReportAudit arranca con `debug=False`, así que ese código nunca se ejecuta. Aun así, la dependencia se actualizó.
10. **El instalador de herramientas.** Antes de ejecutar un binario, comprueba que su huella SHA-256 coincide con la lista publicada por el proyecto: detecta descargas corruptas o alteradas por el camino. Lo que no puede garantizar es que la publicación original sea legítima: si el atacante compromete la propia publicación, como en el caso Trivy de 2026, la huella publicada es la del binario malicioso y la comprobación pasa igual.
11. **Gitleaks: código actual frente a historial.** `gitleaks dir app` solo analiza los archivos tal como están ahora, ya corregidos. `gitleaks git .` recorre todos los commits, y el de importación (2f234fa) sigue conteniendo las dos claves. Lo que cierra el riesgo es la rotación de las credenciales; la regla propia y la baseline impiden además que vuelva a entrar un secreto nuevo.
12. **Por qué pip-audit no se exigió desde la Parte G.** Con 13 vulnerabilidades abiertas, ningún PR se habría podido fusionar, ni siquiera el de Semgrep o el de Dependabot que iban a arreglarlas. La idea del ratchet (trinquete) es primero llevar el sistema al nivel deseado y después prohibir retroceder: en mi repositorio, primero se fusionaron las dependencias corregidas (PR #19, Grype 13 → 0) y solo entonces se exigió pip-audit en `main` (P.4).
13. **Alerta de Dependabot frente al check pip-audit.** Una alerta de Dependabot avisa y propone un PR, pero no impide fusionar nada. El check obligatorio `SCA - pip-audit` sí: convierte «hay una vulnerabilidad conocida» en «este PR no entra en `main`», como se vio en el PR de prueba #25.
14. **`gh attestation verify`.** Demuestra que `reportaudit-1.0.0.tar.gz` lo construyó mi workflow `publicar-version.yml`, desde mi repositorio y la etiqueta v1.0.0, y que nadie lo ha modificado después. No demuestra que el código no tenga fallos de seguridad: eso lo cubren los checks de cada PR y el SBOM. `SHA256SUMS` no basta porque, si un atacante cambia el paquete y también `SHA256SUMS`, `shasum -c` da OK; la firma, en cambio, no la puede falsificar, y la verificación falla (como con `alterado.tar.gz`).
15. **Canal privado frente a Issue.** Un Issue es público: expondría la vulnerabilidad a cualquiera antes de que exista el parche. El canal privado solo lo ven el responsable y el investigador. `SECURITY.md` le dice al investigador por dónde avisar, en qué plazos se responderá, qué versiones tienen soporte y que no habrá acciones legales si actúa de buena fe.
16. **Scorecard: 0 en Maintained.** No es un problema de seguridad: el 0 se debe a que el repositorio tiene menos de 90 días. Enseña que una puntuación hay que leerla junto con su motivo: Scorecard mide prácticas, no seguridad real, y sirve para priorizar mejoras.
17. **Expediente frente a la respuesta B5 de la Práctica 2.** En la P2 relacioné en teoría los requisitos del Anexo I con prácticas y herramientas. Ahora casi todo eso existe de verdad y se puede comprobar con un enlace o un comando: el SBOM CycloneDX atestado en la Release v1.0.0, las huellas y la procedencia firmada con Sigstore, los checks SAST y SCA obligatorios en cada PR, Dependabot, la política `SECURITY.md` con el período de soporte y el canal privado (probado en el simulacro). Lo que sigue sin existir es lo que el propio expediente declara fuera de su alcance: la evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE.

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
| #9 | Make SCA and secret scanning required checks on main  | PR #24 y #26 (jobs pip-audit y Gitleaks), P.4 (4 checks obligatorios) y PR de prueba #25 cerrado sin fusionar |
| #10 | Publish a security policy and a private vulnerability reporting channel  | PR #27 (SECURITY.md), canal privado activado y simulacro GHSA-fw5m-4cxh-wx9g (borrador) |
| #11 | Release v1.0.0 with an SBOM and signed provenance  | PR #28 (workflow de publicación) y Release v1.0.0 verificada |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard  | PR #29 (Scorecard), puntuación 7,4 |
| #13 | Build the CRA evidence index  | PR final de la Parte T (expediente y bitácora) |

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
| SAST - SonarQube Cloud | Sí (desde la Parte G) | ✓ verde (el código no cambia) |
| SAST - CodeQL | Sí (desde la Parte G) | ✓ verde |
| SCA - pip-audit | Sí (P.4) | ✗ rojo: werkzeug 3.0.1 con PYSEC-2026-2043, -2045, -1860, -2046, -2044 y -2320 (corregidas entre 3.0.3 y 3.1.6). PR #25 cerrado sin fusionar |
| Secretos - Gitleaks | Sí (P.4) | ✓ verde (no hay secretos nuevos) |

### Q. Divulgación coordinada (simulacro)

- Informe recibido de (usuario de GitHub): `hutsebautvictor-star` (Víctor Hutsebaut), por *Security → Report a vulnerability*
- Identificador del borrador de aviso (GHSA-…): GHSA-fw5m-4cxh-wx9g, aceptado con *Accept and open as draft* (estado Draft, privado; sin CVE solicitado y sin publicar)
- Severidad y vector CVSS: High, 7.5 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- CWE: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
- Versiones afectadas / versión corregida: paquete `reportaudit` (pip), `< 1.0.0` / `1.0.0`. Crédito: `hutsebautvictor-star` como *Reporter*; comentario de agradecimiento en la conversación del borrador.
- Papel de investigador: envié a Víctor el informe GHSA-9gf6-jw7p-cmm5 en su repositorio, que él aceptó como borrador con mi crédito.

### R. Versión 1.0.0 verificable

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `shasum -a 256 -c SHA256SUMS` (equivalente en macOS) | `reportaudit-1.0.0.tar.gz: OK` y `reportaudit-sbom.cdx.json: OK` |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo pedromedinaps4-del/reportaudit-lab` | ✓ Verification succeeded! (predicado `https://slsa.dev/provenance/v1`, workflow `.github/workflows/publicar-version.yml@refs/tags/v1.0.0`) |
| SBOM atestado | `gh attestation verify … --predicate-type https://cyclonedx.org/bom` | ✓ Verification succeeded! (mismo repositorio, workflow y etiqueta) |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo …` | ✗ Falla: la huella pasa de `8fe7e4e9…` a `96da77f0…` y no existe ninguna atestación para ella (HTTP 404) |

### S. Madurez (OpenSSF Scorecard)

| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | 7,4 | Análisis publicado del 2026-11-29 (commit e486584, Scorecard v5.5.0). 10/10 en Code-Review, Token-Permissions, Dependency-Update-Tool, Dangerous-Workflow, Binary-Artifacts, Security-Policy, Vulnerabilities, SAST y CI-Tests |
| Maintained | 0 | «project was created within the last 90 days»: el repositorio es nuevo; no indica un fallo de seguridad |
| Contributors | 0 | Ningún contribuidor pertenece a una empresa u organización declarada: es un repositorio de prácticas de dos personas |
| License | 0 | No hay archivo LICENSE en el repositorio |
| CII-Best-Practices | 0 | El proyecto no ha solicitado la insignia OpenSSF Best Practices |
| Fuzzing | 0 | No hay pruebas de fuzzing integradas |
| Pinned-Dependencies | 6 | Las acciones de terceros están fijadas por SHA, pero las de GitHub (`actions/*`, `github/codeql-action/*`) siguen con etiqueta (`@v7`, `@v4`) |
| Branch-Protection | sin dato (−1) | Con reglas clásicas, el token del workflow no puede leer la protección de `main`; haría falta un token de administrador |
| Signed-Releases | sin dato (−1) | El primer análisis se ejecutó un minuto antes de publicar la v1.0.0 («no releases found»); se relanzó a mano después de la Release |

### T. Expediente de evidencias

Ver `docs/cra/expediente-evidencias.md`.

Compara el expediente con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora
existe de verdad, y cuál sigue sin existir?
