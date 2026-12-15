"""Alerta de Telegram cuando el Pipeline DevSecOps bloquea un pull request.

Lo ejecuta .github/workflows/notificar-telegram.yml (workflow_run), con el código de main.

    python scripts/ci/notificar_telegram.py <carpeta-del-reporte> [--dry-run]

Datos de entrada:
- La carpeta del artefacto reporte-seguridad (puede no existir: si falló validar-ramas,
  VulnMiner no llegó a correr). Se busca analisis.json dentro de ella.
- Variables de entorno: TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID (secretos), y los datos del run
  que entrega GitHub: REPOSITORIO, PR_NUMERO, RAMA_ORIGEN, RAMA_DESTINO, COMMIT, AUTOR,
  RUN_URL y CONTROLES_FALLIDOS.

Reglas de seguridad:
- El JSON lo genera el código de un PR: se lee solo como datos, cada valor se convierte a texto,
  se recorta y se escapa antes de mandarlo con parse_mode=HTML. No se envían fragmentos de código.
- Los datos del PR se toman primero de GitHub (variables de entorno) y solo si faltan del reporte.
- El token nunca se imprime. Cualquier error del envío se registra como ::warning:: y el script
  sale con 0: la notificación no puede cambiar el resultado del pipeline (escenario E12).
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from html import escape
from pathlib import Path

API_TELEGRAM = "https://api.telegram.org"
NOMBRE_REPORTE = "analisis.json"
TAMANO_MAXIMO_REPORTE = 20 * 1024 * 1024   # un reporte normal pesa unos KB
MAXIMO_HALLAZGOS = 10
LIMITE_MENSAJE = 4096                       # límite de Telegram por mensaje
TIEMPO_ESPERA = 15                          # segundos

SEVERIDADES = {"Critica": "Crítica", "Alta": "Alta", "Media": "Media", "Baja": "Baja"}


def aviso(texto):
    """Advertencia visible en el log de GitHub Actions."""
    print(f"::warning::{texto}")


def texto(valor, maximo=200):
    """Convierte un valor no confiable a texto plano, recortado y escapado para HTML."""
    if valor is None or isinstance(valor, (dict, list)):
        return ""
    limpio = " ".join(str(valor).split())
    if len(limpio) > maximo:
        limpio = limpio[: maximo - 1] + "…"
    return escape(limpio, quote=False)


def como_dict(valor):
    return valor if isinstance(valor, dict) else {}


def cargar_reporte(carpeta):
    """Devuelve el reporte de VulnMiner o None si no existe o no se puede leer."""
    if not carpeta:
        return None
    base = Path(carpeta)
    if not base.is_dir():
        return None
    candidatos = sorted(base.rglob(NOMBRE_REPORTE))
    if not candidatos:
        return None
    ruta = candidatos[0]
    try:
        if ruta.stat().st_size > TAMANO_MAXIMO_REPORTE:
            aviso("El reporte supera el tamaño máximo; se envía la alerta sin detalle.")
            return None
        datos = json.loads(ruta.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        aviso("El reporte no es un JSON válido; se envía la alerta sin detalle.")
        return None
    return datos if isinstance(datos, dict) else None


def hallazgos_bloqueantes(reporte):
    hallazgos = reporte.get("hallazgos") if reporte else None
    if not isinstance(hallazgos, list):
        return []
    return [h for h in hallazgos if isinstance(h, dict) and h.get("bloqueante") is True]


def linea_hallazgo(h):
    """'• Crítica · A08:2025 · CWE-502' y debajo 'servicio/archivo:línea'."""
    severidad = SEVERIDADES.get(h.get("severidad"), h.get("severidad"))
    categorias = [como_dict(h.get(c)).get("codigo") for c in ("owasp2025", "api2023")]
    cwe = como_dict(h.get("cwe")).get("id") or como_dict(h.get("cwe_sugerido")).get("id")
    partes = [texto(p, 40) for p in [severidad, *categorias, cwe] if p]
    ruta = h.get("ruta_en_proyecto") or h.get("archivo")
    ubicacion = texto(ruta, 150)
    linea = h.get("linea")
    if isinstance(linea, int) and not isinstance(linea, bool):
        ubicacion += f":{linea}"
    return f" • {' · '.join(partes) or 'Sin categoría'}\n   <code>{ubicacion or 'ubicación desconocida'}</code>"


def motivo_del_bloqueo(resultado, controles_fallidos, hay_reporte):
    estado = resultado.get("estado")
    if estado == "RECHAZADO":
        return "Vulnerabilidades bloqueantes detectadas por VulnMiner"
    if estado == "ERROR":
        return "VulnMiner no completó el análisis: bloqueo preventivo"
    if "Validación de ramas" in controles_fallidos:
        return "Flujo de ramas inválido (solo feature/* → dev → test → main)"
    if controles_fallidos:
        return "Falló un control obligatorio del pipeline"
    if not hay_reporte:
        return "Flujo de ramas inválido o el análisis no generó reporte"
    return "El pipeline no aprobó la integración"


def armar_mensaje(reporte, entorno):
    """Arma el mensaje en HTML de Telegram con la estructura de la Figura 9 del enunciado."""
    reporte = reporte or {}
    contexto = como_dict(reporte.get("contexto"))
    resultado = como_dict(reporte.get("resultado"))

    def dato(variable, clave):
        # primero lo que dice GitHub; el reporte solo completa lo que falte
        return entorno.get(variable) or contexto.get(clave)

    repositorio = dato("REPOSITORIO", "repositorio")
    numero_pr = dato("PR_NUMERO", "pull_request")
    origen, destino = dato("RAMA_ORIGEN", "rama_origen"), dato("RAMA_DESTINO", "rama_destino")
    commit = dato("COMMIT", "commit")
    autor = dato("AUTOR", "autor")
    url_run = dato("RUN_URL", "url_run")
    controles = [c.strip() for c in (entorno.get("CONTROLES_FALLIDOS") or "").split(",") if c.strip()]

    bloqueantes = hallazgos_bloqueantes(reporte)
    servicios = sorted({str(h.get("servicio")) for h in bloqueantes if h.get("servicio")})

    pr = f"#{texto(numero_pr, 10)}" if numero_pr else "sin número"
    if origen or destino:
        pr += f" · {texto(origen, 80) or '?'} → {texto(destino, 80) or '?'}"

    lineas = [
        "🚨 <b>ALERTA DE SEGURIDAD: MERGE BLOQUEADO</b>",
        "",
        f"<b>Repositorio:</b> {texto(repositorio, 100) or 'desconocido'}",
        f"<b>Desarrollador:</b> {'@' + texto(autor, 40) if autor else 'desconocido'}",
        f"<b>Pull Request:</b> {pr}",
        f"<b>Commit:</b> <code>{texto(str(commit)[:7] if isinstance(commit, str) else None) or 'desconocido'}</code>",
        f"<b>Motivo:</b> {texto(motivo_del_bloqueo(resultado, controles, bool(reporte)), 120)}",
    ]
    if controles:
        lineas.append(f"<b>Controles fallidos:</b> {texto(', '.join(controles), 400)}")
    if servicios:
        lineas.append(f"<b>Microservicios:</b> {texto(', '.join(servicios), 200)}")
    if resultado.get("estado") == "ERROR" and resultado.get("motivo"):
        lineas.append(f"<b>Detalle:</b> {texto(resultado.get('motivo'), 300)}")
    if bloqueantes:
        lineas.append(f"<b>Vulnerabilidades bloqueantes:</b> {len(bloqueantes)}")
        lineas += [linea_hallazgo(h) for h in bloqueantes[:MAXIMO_HALLAZGOS]]
        if len(bloqueantes) > MAXIMO_HALLAZGOS:
            lineas.append(f" … y {len(bloqueantes) - MAXIMO_HALLAZGOS} más en el reporte")
    lineas.append("<b>Estado:</b> integración rechazada")
    if url_run and str(url_run).startswith("https://"):
        lineas.append(f"<b>Reporte:</b> {texto(url_run, 300)}")

    mensaje = "\n".join(lineas)
    if len(mensaje) > LIMITE_MENSAJE:
        # recorte de seguridad; con MAXIMO_HALLAZGOS no debería pasar
        mensaje = "\n".join(lineas[:12]) + "\n… (mensaje recortado, ver el reporte)"
    return mensaje


def enviar(token, chat_id, mensaje):
    """Envía el mensaje por la API de Telegram. Devuelve True si Telegram lo aceptó."""
    datos = urllib.parse.urlencode({
        "chat_id": chat_id,
        "text": mensaje,
        "parse_mode": "HTML",
        "disable_web_page_preview": "true",
    }).encode()
    solicitud = urllib.request.Request(f"{API_TELEGRAM}/bot{token}/sendMessage", data=datos, method="POST")
    try:
        with urllib.request.urlopen(solicitud, timeout=TIEMPO_ESPERA) as respuesta:
            return respuesta.status == 200
    except urllib.error.HTTPError as e:
        # solo el código y la descripción de Telegram; nunca la URL, que contiene el token
        try:
            descripcion = json.loads(e.read().decode("utf-8")).get("description", "")
        except (OSError, ValueError, AttributeError):
            descripcion = ""
        aviso(f"Telegram rechazó la alerta (HTTP {e.code}). {descripcion.replace(token, '***')}".strip())
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        motivo = getattr(e, "reason", e)
        aviso(f"No se pudo conectar con Telegram: {type(motivo).__name__}")
    return False


def main(argv):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")   # la consola de Windows no es UTF-8 por defecto
    simulacion = "--dry-run" in argv
    argumentos = [a for a in argv if a != "--dry-run"]
    carpeta = argumentos[0] if argumentos else None

    mensaje = armar_mensaje(cargar_reporte(carpeta), os.environ)
    if simulacion:
        print(mensaje)
        return 0

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        aviso("Faltan TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID en el environment telegram: no se envió la alerta.")
        return 0

    if enviar(token, chat_id, mensaje):
        print("Alerta enviada a Telegram.")
    else:
        aviso("La alerta de Telegram no se envió. El bloqueo del pull request no cambia.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
