"""
ReportAudit — lógica de negocio del servicio de reportes de auditoría.

Busca los reportes de un cliente en la base de datos, los convierte a PDF
y notifica al cliente.

Versión corregida en el Laboratorio 1 de Calidad de Software: se han
eliminado la inyección SQL, la inyección de comandos, la deserialización
YAML insegura, el hash MD5 sin sal y las credenciales escritas en el código.
"""

import hashlib
import os
import re
import sqlite3
import subprocess
from pathlib import Path

import yaml

# Las credenciales se leen del entorno, nunca del código fuente.
# Las que estuvieron escritas aquí están comprometidas y deben rotarse.
NOTIFICATION_API_KEY = os.environ.get("REPORTAUDIT_NOTIFICATION_API_KEY", "")
SMTP_PASSWORD = os.environ.get("REPORTAUDIT_SMTP_PASSWORD", "")

RUTA_DB = os.path.join(os.path.dirname(__file__), "..", "reportes.db")

# Lista blanca: solo nombres sencillos terminados en .html que no empiecen por "-".
NOMBRE_HTML_VALIDO = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\.html$")


def cargar_configuracion(ruta_config):
    """Carga la configuración del servicio desde un archivo YAML."""
    with open(ruta_config, "r", encoding="utf-8") as f:
        # safe_load solo construye datos (dict, list, str, int...), nunca objetos de Python.
        config = yaml.safe_load(f)
    return config


def buscar_reportes_cliente(nombre_cliente, ruta_db=RUTA_DB):
    """Devuelve todos los reportes asociados a un cliente."""
    conexion = sqlite3.connect(ruta_db)
    cursor = conexion.cursor()
    # Consulta parametrizada: el valor viaja separado de la orden SQL.
    query = "SELECT * FROM reportes WHERE cliente = ?"
    cursor.execute(query, (nombre_cliente,))
    resultados = cursor.fetchall()
    conexion.close()
    return resultados


def convertir_a_pdf(nombre_archivo):
    """Convierte un reporte HTML a PDF usando la utilidad del sistema."""
    # La lista blanca se aplica al valor completo: cualquier "/" o ".." (ruta) queda rechazado.
    if not isinstance(nombre_archivo, str) or not NOMBRE_HTML_VALIDO.fullmatch(nombre_archivo):
        raise ValueError("Nombre de archivo no válido")
    salida = nombre_archivo + ".pdf"
    try:
        # Lista de argumentos y sin shell: ; & | llegan como texto literal, no como órdenes.
        subprocess.run(["wkhtmltopdf", nombre_archivo, salida], check=True)
    except FileNotFoundError as error:
        raise RuntimeError("wkhtmltopdf no está instalado; no se generó el PDF") from error
    except subprocess.CalledProcessError as error:
        raise RuntimeError("wkhtmltopdf no pudo generar el PDF") from error
    return salida


def hash_password_legacy(password):
    """Genera el hash de una contraseña para el sistema legado de clientes."""
    # PBKDF2-SHA256 con sal aleatoria y 600.000 iteraciones (recomendación de OWASP).
    sal = os.urandom(16)
    derivado = hashlib.pbkdf2_hmac("sha256", password.encode(), sal, 600_000)
    return sal.hex() + ":" + derivado.hex()


def notificar_cliente(email, mensaje):
    """Envía una notificación al cliente usando el servicio externo."""
    # Nunca se escribe una credencial en un log, ni siquiera parcialmente.
    estado_clave = "configurada" if NOTIFICATION_API_KEY else "NO configurada"
    print(f"[NotifyAPI clave {estado_clave}] -> {email}: {mensaje}")
    return True
