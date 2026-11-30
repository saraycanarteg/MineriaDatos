"""
Modelo de clasificación de VulnMiner y asignación de etiquetas OWASP.

El modelo trabaja en dos etapas, ambas aprendidas de los datos:

  1. Detección: un clasificador binario estima la probabilidad de que el
     fragmento sea vulnerable.
  2. Tipificación: un clasificador multiclase estima a qué debilidad CWE se
     refiere el fragmento. Se entrena con ejemplos vulnerables y seguros,
     porque un fragmento seguro también "trata" de una debilidad concreta
     (la que evita), y eso duplica los datos disponibles para cada CWE.

Las categorías OWASP Top 10:2025 y API Security Top 10:2023 se obtienen del
CWE predicho mediante la tabla documentada data/mapeo_cwe_owasp.csv, de modo
que un hallazgo puede recibir una etiqueta de cada estándar. Si la confianza
de la tipificación no alcanza el umbral, el hallazgo se marca como pendiente
de revisión en lugar de asignarle una categoría arbitraria.

La herramienta CLI usa esta clase para predecir sin volver a entrenar.
"""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from vulnminer.catalogo import API_2023, OWASP_2025
from vulnminer.features import limpiar_codigo

RAIZ = Path(__file__).resolve().parents[1]
RUTA_MODELO = RAIZ / "models" / "modelo.joblib"
RUTA_MAPEO = RAIZ / "data" / "mapeo_cwe_owasp.csv"

NO_VULNERABLE = "No vulnerable"
REQUIERE_VERIFICACION = "Requiere verificacion"
PENDIENTE_REVISION = "Pendiente de revision"


def cargar_mapeo(ruta=RUTA_MAPEO):
    """Devuelve {cwe: (owasp2025, api2023, nombre_cwe)} a partir de la tabla de correspondencias."""
    m = pd.read_csv(ruta, keep_default_na=False)
    return {f.cwe: (f.owasp2025, f.api2023, f.nombre_cwe) for f in m.itertuples()}


def etiquetas_de_cwe(cwe, mapeo):
    """Lista de etiquetas OWASP (ambos estándares) que corresponden a un CWE."""
    owasp, api, _ = mapeo.get(cwe, ("", "", ""))
    return [e for e in (owasp, api) if e]


class ModeloVulnMiner:
    """Agrupa el preprocesador, los dos clasificadores, el mapeo y los umbrales."""

    def __init__(self, preprocesador, clf_vulnerable, clf_cwe, mapeo,
                 umbral_vulnerable=0.5, umbral_categoria=0.5, metadatos=None):
        self.preprocesador = preprocesador
        self.clf_vulnerable = clf_vulnerable
        self.clf_cwe = clf_cwe
        self.mapeo = mapeo
        self.umbral_vulnerable = umbral_vulnerable
        self.umbral_categoria = umbral_categoria
        self.metadatos = metadatos or {}

    # ------------------------------------------------------------------ E/S
    def guardar(self, ruta=RUTA_MODELO):
        joblib.dump(self.__dict__, ruta)

    @classmethod
    def cargar(cls, ruta=RUTA_MODELO):
        estado = joblib.load(ruta)
        return cls(**estado)

    # --------------------------------------------------------- predicción
    def transformar(self, codigos, tipos, limpio=False):
        """Aplica limpieza y preprocesador. `tipos` puede ser una lista o un único tipo."""
        codigos = list(codigos)
        if isinstance(tipos, str):
            tipos = [tipos] * len(codigos)
        if not limpio:
            codigos = [limpiar_codigo(c, t) for c, t in zip(codigos, tipos)]
        df = pd.DataFrame({"codigo_limpio": codigos, "tipo_archivo": list(tipos)})
        return self.preprocesador.transform(df)

    def probabilidades(self, X):
        """Probabilidad de vulnerable y matriz de probabilidades por CWE para una matriz ya transformada."""
        p_vul = self.clf_vulnerable.predict_proba(X)[:, 1]
        p_cwe = self.clf_cwe.predict_proba(X)
        return p_vul, p_cwe

    def asignar(self, p_vul, p_cwe):
        """Convierte probabilidades en predicciones con etiquetas OWASP y estado."""
        clases = self.clf_cwe.classes_
        salida = []
        for pv, fila in zip(p_vul, p_cwe):
            orden = np.argsort(fila)[::-1]
            cwe, pc = clases[orden[0]], float(fila[orden[0]])
            pred = {
                "prob_vulnerable": float(pv),
                "vulnerable": bool(pv >= self.umbral_vulnerable),
                "cwe": cwe,
                "prob_cwe": pc,
                "cwe_alternativo": clases[orden[1]] if len(orden) > 1 else "",
                "owasp2025": "",
                "api2023": "",
                "estado": NO_VULNERABLE,
            }
            if pred["vulnerable"]:
                if pc >= self.umbral_categoria:
                    owasp, api, _ = self.mapeo.get(cwe, ("", "", ""))
                    pred.update(owasp2025=owasp, api2023=api, estado=REQUIERE_VERIFICACION)
                else:
                    pred["estado"] = PENDIENTE_REVISION
            salida.append(pred)
        return salida

    def predecir(self, codigos, tipos, limpio=False):
        X = self.transformar(codigos, tipos, limpio=limpio)
        return self.asignar(*self.probabilidades(X))

    def proba_texto(self, textos, tipo_archivo):
        """
        Probabilidades [seguro, vulnerable] para una lista de textos ya limpios.
        Es la función que necesita un explicador como LIME.
        """
        X = self.transformar(textos, tipo_archivo, limpio=True)
        p = self.clf_vulnerable.predict_proba(X)[:, 1]
        return np.column_stack([1 - p, p])

    # ---------------------------------------------------------- utilidades
    def descripcion_etiqueta(self, etiqueta):
        return OWASP_2025.get(etiqueta) or API_2023.get(etiqueta, "")
