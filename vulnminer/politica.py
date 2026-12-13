"""
Política de bloqueo para el pipeline DevSecOps (Parcial II).

El modelo reporta hallazgos potenciales; la política decide cuáles impiden el
merge. Por defecto bloquean los hallazgos clasificados ("Requiere verificacion")
de severidad Crítica o Alta, y los "Pendiente de revision" quedan como
advertencia. Los falsos positivos aceptados se declaran en un archivo de
excepciones con su justificación, protegido por CODEOWNERS.

Códigos de salida de `vulnminer scan`:
    0  sin hallazgos bloqueantes (APROBADO)
    1  hay hallazgos bloqueantes (RECHAZADO)
    2  el análisis no se pudo completar (ERROR): bloqueo preventivo
"""

import copy
from pathlib import Path

import yaml

from vulnminer.analisis import ORDEN_SEVERIDAD
from vulnminer.modelo import PENDIENTE_REVISION, REQUIERE_VERIFICACION

APROBADO, RECHAZADO, ERROR = "APROBADO", "RECHAZADO", "ERROR"
CODIGOS = {APROBADO: 0, RECHAZADO: 1, ERROR: 2}

POR_DEFECTO = {
    "bloquear": {"estados": [REQUIERE_VERIFICACION], "severidades": ["Critica", "Alta"], "confianza_minima": 0.0},
    "advertir": {"estados": [PENDIENTE_REVISION], "cwe": []},
    "excluir": [],
    "excepciones": [],
}
ESTADOS = {REQUIERE_VERIFICACION, PENDIENTE_REVISION}


class ErrorPolitica(Exception):
    """La política o el archivo de excepciones no son válidos."""


def _leer_yaml(ruta):
    try:
        with open(ruta, encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except OSError as e:
        raise ErrorPolitica(f"no se pudo leer {ruta}: {e.strerror or e}") from e
    except yaml.YAMLError as e:
        raise ErrorPolitica(f"{ruta} no es un YAML válido: {e}") from e


def _normalizar(ruta):
    """Ruta relativa con '/' y sin el './' inicial (conserva carpetas como '.github/')."""
    ruta = str(ruta).replace("\\", "/")
    while ruta.startswith("./"):
        ruta = ruta[2:]
    return ruta


def _lista(valor, campo):
    if valor is None:
        return []
    if not isinstance(valor, list) or not all(isinstance(v, str) for v in valor):
        raise ErrorPolitica(f"'{campo}' debe ser una lista de textos")
    return valor


def _excepciones(datos, origen):
    lista = datos.get("excepciones") if isinstance(datos, dict) else datos
    if lista is None:
        return []
    if not isinstance(lista, list):
        raise ErrorPolitica(f"{origen}: 'excepciones' debe ser una lista")
    salida = []
    for n, e in enumerate(lista, 1):
        if not isinstance(e, dict) or not e.get("archivo") or not e.get("cwe"):
            raise ErrorPolitica(f"{origen}: la excepción {n} necesita 'archivo' y 'cwe'")
        if not str(e.get("justificacion") or "").strip():
            raise ErrorPolitica(f"{origen}: la excepción {n} ({e['archivo']}) no tiene justificación")
        salida.append({"archivo": _normalizar(e["archivo"]),
                       "cwe": str(e["cwe"]).upper(),
                       "linea": int(e["linea"]) if e.get("linea") is not None else None,
                       "justificacion": str(e["justificacion"]).strip(),
                       "aprobado_por": e.get("aprobado_por")})
    return salida


def cargar(ruta=None, raiz="."):
    """
    Lee la política. Sin ruta se usa la política por defecto. Las rutas de
    `excepciones` se resuelven desde la raíz del proyecto analizado.
    """
    politica = copy.deepcopy(POR_DEFECTO)
    if ruta is None:
        politica["origen"] = "por defecto"
        return politica
    datos = _leer_yaml(ruta)
    if not isinstance(datos, dict):
        raise ErrorPolitica(f"{ruta}: se esperaba un diccionario en la raíz del archivo")

    bloquear = datos.get("bloquear") or {}
    advertir = datos.get("advertir") or {}
    politica["bloquear"]["estados"] = _lista(bloquear.get("estados", politica["bloquear"]["estados"]),
                                             "bloquear.estados")
    politica["bloquear"]["severidades"] = _lista(bloquear.get("severidades", politica["bloquear"]["severidades"]),
                                                 "bloquear.severidades")
    try:
        politica["bloquear"]["confianza_minima"] = float(bloquear.get("confianza_minima", 0.0))
    except (TypeError, ValueError):
        raise ErrorPolitica("'bloquear.confianza_minima' debe ser un número entre 0 y 1") from None
    politica["advertir"]["estados"] = _lista(advertir.get("estados", politica["advertir"]["estados"]),
                                             "advertir.estados")
    politica["advertir"]["cwe"] = [c.upper() for c in _lista(advertir.get("cwe"), "advertir.cwe")]
    politica["excluir"] = [_normalizar(p) for p in _lista(datos.get("excluir"), "excluir")]

    desconocidos = [v for v in politica["bloquear"]["estados"] + politica["advertir"]["estados"] if v not in ESTADOS]
    desconocidos += [v for v in politica["bloquear"]["severidades"] if v not in ORDEN_SEVERIDAD]
    if desconocidos:
        raise ErrorPolitica(f"valores desconocidos en la política: {', '.join(desconocidos)} "
                            f"(estados: {', '.join(sorted(ESTADOS))}; severidades: {', '.join(ORDEN_SEVERIDAD)}; "
                            f"se escriben sin tilde)")
    if not 0 <= politica["bloquear"]["confianza_minima"] <= 1:
        raise ErrorPolitica("'bloquear.confianza_minima' debe estar entre 0 y 1")

    excepciones = datos.get("excepciones")
    if isinstance(excepciones, str):
        archivo = Path(raiz) / excepciones
        politica["archivo_excepciones"] = excepciones
        # el archivo es opcional: solo se crea si aparece un falso positivo inevitable
        excepciones = _excepciones(_leer_yaml(archivo), excepciones) if archivo.is_file() else []
    else:
        excepciones = _excepciones(excepciones, str(ruta))
    politica["excepciones"] = excepciones
    politica["origen"] = Path(ruta).as_posix()
    return politica


def excluida(ruta_relativa, politica):
    """True si la ruta (relativa a la raíz del proyecto, con '/') está excluida del análisis."""
    ruta = _normalizar(ruta_relativa)
    for prefijo in politica["excluir"]:
        p = prefijo.rstrip("/")
        if ruta == p or ruta.startswith(p + "/"):
            return True
    return False


def _excepcion(h, politica):
    cwe = (h["cwe"] or h["cwe_sugerido"] or {}).get("id", "").upper()
    for e in politica["excepciones"]:
        if e["archivo"] == h["ruta_en_proyecto"] and e["cwe"] == cwe and e["linea"] in (None, h["linea"]):
            return e
    return None


def evaluar(resultado, politica):
    """
    Marca cada hallazgo como bloqueante o advertencia y agrega al resultado el
    bloque `resultado` con el veredicto general. Devuelve el código de salida.
    """
    b, a = politica["bloquear"], politica["advertir"]
    bloqueantes = advertencias = exceptuados = 0
    for h in resultado["hallazgos"]:
        excepcion = _excepcion(h, politica)
        solo_advertir = (h["cwe"] or h["cwe_sugerido"] or {}).get("id", "").upper() in a["cwe"]
        bloquea = (h["estado"] in b["estados"] and h["severidad"] in b["severidades"]
                   and h["confianza"] >= b["confianza_minima"] and not solo_advertir)
        h["bloqueante"] = bloquea and excepcion is None
        h["advertencia"] = not h["bloqueante"] and (h["estado"] in a["estados"] or solo_advertir
                                                    or excepcion is not None)
        h["excepcion"] = ({"justificacion": excepcion["justificacion"], "aprobado_por": excepcion["aprobado_por"]}
                          if excepcion else None)
        bloqueantes += h["bloqueante"]
        advertencias += h["advertencia"]
        exceptuados += bloquea and excepcion is not None

    estado = RECHAZADO if bloqueantes else APROBADO
    resultado["resultado"] = {
        "estado": estado,
        "codigo_salida": CODIGOS[estado],
        "bloqueantes": bloqueantes,
        "advertencias": advertencias,
        "exceptuados": exceptuados,
        "motivo": (f"{bloqueantes} hallazgo(s) bloqueante(s): integración rechazada" if bloqueantes
                   else "Sin hallazgos bloqueantes"),
        "politica": {"origen": politica["origen"], "bloquear": politica["bloquear"],
                     "advertir": politica["advertir"], "excluir": politica["excluir"],
                     "excepciones": len(politica["excepciones"])},
    }
    return CODIGOS[estado]


def resultado_error(motivo, contexto=None):
    """Reporte mínimo cuando el análisis no se pudo completar (código 2)."""
    return {
        "herramienta": {"nombre": "VulnMiner"},
        "contexto": contexto or {},
        "resultado": {"estado": ERROR, "codigo_salida": CODIGOS[ERROR], "bloqueantes": None,
                      "advertencias": None, "exceptuados": None,
                      "motivo": f"El análisis no se completó: {motivo}. Bloqueo preventivo."},
        "hallazgos": [],
    }
