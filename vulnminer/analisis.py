"""
Análisis de un proyecto de microservicios con el modelo entrenado.

Proceso (sección 8.3 del enunciado):

  1. Identificar la raíz del proyecto y descubrir los microservicios.
  2. Seleccionar los archivos de código y configuración soportados.
  3. Dividirlos en fragmentos con su ubicación.
  4. Extraer las características con el mismo preprocesador del entrenamiento
     y aplicar el modelo (detección + tipificación CWE).
  5. Asignar las categorías OWASP a partir del CWE predicho.
  6. Localizar la línea de evidencia y describir el hallazgo.

La línea de evidencia se obtiene del propio modelo: cada línea del fragmento
se transforma por separado y se elige la que más contribuye a la predicción
de "vulnerable" según los coeficientes de la regresión logística.
"""

import time
from datetime import datetime
from pathlib import Path

import numpy as np

from vulnminer import __version__
from vulnminer.catalogo import API_2023, NO_EVALUADAS, OWASP_2025
from vulnminer.conocimiento import info, severidad
from vulnminer.descubrimiento import descubrir
from vulnminer.features import limpiar_codigo
from vulnminer.fragmentos import fragmentar
from vulnminer.modelo import PENDIENTE_REVISION, REQUIERE_VERIFICACION

ESTANDARES = {"owasp2025": "OWASP Top 10:2025", "api2023": "OWASP API Security Top 10:2023"}
ORDEN_SEVERIDAD = {"Critica": 0, "Alta": 1, "Media": 2, "Baja": 3}

DESCRIPCION_INDICADORES = {
    "sql_dinamico": "consulta SQL construida dinámicamente",
    "sql_parametrizado": "consulta SQL parametrizada",
    "ejecucion_comandos": "ejecución de comandos del sistema",
    "shell_activado": "ejecución con shell=True",
    "evaluacion_dinamica": "evaluación dinámica de código",
    "deserializacion": "deserialización de datos",
    "parser_xml": "procesamiento de XML",
    "cripto_debil": "algoritmo criptográfico o hash débil",
    "cripto_fuerte": "algoritmo criptográfico robusto",
    "aleatorio_inseguro": "generador aleatorio no criptográfico",
    "aleatorio_seguro": "generador aleatorio criptográfico",
    "cookies": "creación de cookies",
    "cookie_segura": "cookie con atributo Secure",
    "cookie_no_segura": "cookie sin atributo Secure",
    "control_roles": "control de roles",
    "usuario_autenticado": "uso del usuario autenticado",
    "verificacion_propietario": "verificación del propietario del recurso",
    "uso_jwt": "uso de tokens JWT",
    "jwt_sin_verificar": "JWT sin verificar la firma",
    "credencial_literal": "credencial o secreto literal",
    "variable_entorno": "lectura de variables de entorno",
    "limite_intentos": "límite de intentos",
    "validacion_entrada": "validación de la entrada",
    "entrada_usuario": "lectura de datos de la petición",
    "endpoints": "definición de endpoint REST",
    "parametro_ruta": "parámetro en la ruta",
    "peticion_saliente": "petición HTTP saliente",
    "validacion_url": "validación de URL o host",
    "redireccion": "redirección",
    "asignacion_dinamica": "asignación dinámica de atributos",
    "consulta_completa": "consulta sin filtros (findAll / all)",
    "paginacion": "paginación",
    "limite_maximo": "límite máximo",
    "bloques_excepcion": "manejo de excepciones",
    "excepcion_expuesta": "detalle de excepción expuesto",
    "excepcion_silenciada": "excepción silenciada",
    "registro_eventos": "registro de eventos (logging)",
    "registro_concatenado": "log con datos concatenados",
    "registro_sensible": "dato sensible en el log",
    "modo_debug": "modo de depuración activo",
    "cors_abierto": "CORS abierto a cualquier origen",
    "exposicion_diagnostico": "exposición de información de diagnóstico",
    "contenedor_privilegiado": "contenedor con privilegios",
    "imagen_sin_version": "imagen sin versión fija (latest)",
    "endurecimiento_contenedor": "endurecimiento del contenedor",
    "dependencias_declaradas": "dependencias declaradas con versión",
    "sql_placeholder": "marcador de parámetro SQL (?, :param, $1)",
    "comando_sin_shell": "comando como lista de argumentos, sin shell",
    "xml_seguro": "parser XML con entidades externas desactivadas",
    "guardia_autenticacion": "guard o middleware de autenticación",
    "jwt_verificado": "JWT con verificación de firma",
    "validacion_tipo": "conversión o validación de tipo del parámetro",
    "api_esquema_seguridad": "esquema de seguridad declarado en OpenAPI",
    "api_seguridad_vacia": "operación OpenAPI con security vacío",
    "api_scopes": "scopes o roles exigidos en OpenAPI",
    "api_servidor_http": "servidor OpenAPI publicado por HTTP",
    "api_esquema_texto": "campo de tipo cadena o lista en el esquema",
    "api_limite_esquema": "límites declarados en el esquema (maxLength, maxItems, maximum)",
    "api_propiedades_abiertas": "esquema que acepta propiedades adicionales",
    "api_propiedades_protegidas": "esquema cerrado o con campos de solo lectura",
    "ruta_administrativa": "ruta administrativa",
    "acceso_archivo": "lectura o escritura de archivos",
    "ruta_normalizada": "ruta normalizada o confinada al directorio base",
}


def _legible(nombre):
    if nombre.startswith("ind__"):
        return DESCRIPCION_INDICADORES.get(nombre[5:], nombre[5:])
    return nombre.replace("tfidf__", "")


def coeficientes_lineales(clf):
    """
    Coeficientes de un clasificador lineal. Si el clasificador está calibrado
    (SVM lineal con CalibratedClassifierCV), se promedian los de los modelos
    internos: la calibración sigmoide es una función creciente de la decisión
    lineal, así que el signo y el orden de las contribuciones se conservan.
    """
    coef = getattr(clf, "coef_", None)
    if coef is None and hasattr(clf, "calibrated_classifiers_"):
        internos = [getattr(c.estimator, "coef_", None) for c in clf.calibrated_classifiers_]
        if internos and all(c is not None for c in internos):
            coef = np.mean(internos, axis=0)
    return None if coef is None else np.asarray(coef)[0]


class Localizador:
    """Usa los coeficientes del clasificador de detección para explicar y ubicar cada hallazgo."""

    def __init__(self, modelo):
        self.modelo = modelo
        nombres = modelo.preprocesador.get_feature_names_out()
        self.nombres = np.array(nombres)
        self.coef = coeficientes_lineales(modelo.clf_vulnerable)
        self.es_tipo = np.array([n.startswith("tipo__") for n in nombres])
        self.es_ind = np.array([n.startswith("ind__") for n in nombres])

    def contribuciones(self, fila):
        """Contribución de cada característica presente en el fragmento (coeficiente x valor)."""
        if self.coef is None:
            return {}
        fila = fila.tocsr()
        return {i: float(v * self.coef[i]) for i, v in zip(fila.indices, fila.data) if not self.es_tipo[i]}

    def explicar(self, fila, n=5):
        c = self.contribuciones(fila)
        positivas = sorted(((v, i) for i, v in c.items() if v > 0), reverse=True)
        patrones = [_legible(self.nombres[i]) for v, i in positivas if self.es_ind[i]][:n]
        terminos = [_legible(self.nombres[i]) for v, i in positivas if not self.es_ind[i]][:n]
        if self.coef is None:
            fila = fila.tocsr()
            patrones = [_legible(self.nombres[i]) for i in fila.indices if self.es_ind[i]][:n]
        return patrones, terminos

    def lineas_relevantes(self, casos):
        """
        casos: lista de (fragmento, tipo_archivo). Devuelve, para cada caso, el índice de la
        línea del fragmento que más contribuye hacia "vulnerable".

        Se priorizan (1) las líneas propias del fragmento frente a la cabecera repetida
        (imports, declaración de la clase) y (2) las líneas donde se activa algún indicador
        de seguridad que el modelo pondera hacia vulnerable; entre ellas, la de mayor
        contribución total.
        """
        textos, tipos, dueno = [], [], []
        for k, (frag, tipo) in enumerate(casos):
            for j, linea in enumerate(frag.codigo.split("\n")[:len(frag.lineas)]):
                textos.append(limpiar_codigo(linea, tipo) if linea.strip() else "\n")
                tipos.append(tipo)
                dueno.append((k, j))
        mejor = [None] * len(casos)
        if not textos:
            return mejor
        X = self.modelo.transformar(textos, tipos, limpio=True).tocsr()
        if self.coef is not None:
            total = X @ np.where(self.es_tipo, 0.0, self.coef)
            indicadores = np.asarray(X[:, self.es_ind].multiply(self.coef[self.es_ind]).maximum(0).sum(axis=1)).ravel()
        else:
            indicadores = np.asarray(X[:, self.es_ind].sum(axis=1)).ravel()
            total = indicadores
        for (k, j), t, ind in zip(dueno, total, indicadores):
            if t <= 0 and ind <= 0:
                continue
            frag = casos[k][0]
            propia = frag.inicio <= frag.lineas[j] <= frag.fin
            clave = (propia, ind > 0, t)
            if mejor[k] is None or clave > mejor[k][1]:
                mejor[k] = (j, clave)
        return [m[0] if m else None for m in mejor]


def _contexto(lineas_archivo, linea, radio=2):
    ini, fin = max(1, linea - radio), min(len(lineas_archivo), linea + radio)
    return [{"linea": n, "codigo": lineas_archivo[n - 1].rstrip()} for n in range(ini, fin + 1)]


def analizar(raiz, modelo, estandares=("owasp2025", "api2023"), umbral=None, incluir_tests=False,
             excluir=None, solo=None):
    """
    Analiza el proyecto y devuelve un diccionario con el resultado completo.

    excluir: función que recibe una ruta relativa a la raíz y dice si se omite (política).
    solo: conjunto de rutas relativas a la raíz (por ejemplo, las del git diff de un PR).
          Los microservicios se descubren en todo el proyecto, pero solo se analizan
          esos archivos.
    """
    t0 = time.time()
    raiz = Path(raiz).resolve()
    if umbral is not None:
        modelo.umbral_vulnerable = umbral
    servicios = descubrir(raiz, incluir_tests=incluir_tests, excluir=excluir)
    if solo is not None:
        for s in servicios:
            s.archivos = [a for a in s.archivos if a.ruta.relative_to(raiz).as_posix() in solo]

    casos, textos_archivo = [], {}
    for s in servicios:
        for a in s.archivos:
            try:
                texto = a.ruta.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            textos_archivo[a.ruta] = texto.replace("\r\n", "\n").split("\n")
            for f in fragmentar(texto, a.tipo_archivo):
                casos.append((s, a, f))

    hallazgos = []
    if casos:
        limpios = [limpiar_codigo(f.codigo, a.tipo_archivo) for _, a, f in casos]
        X = modelo.transformar(limpios, [a.tipo_archivo for _, a, _ in casos], limpio=True).tocsr()
        predicciones = modelo.asignar(*modelo.probabilidades(X))
        localizador = Localizador(modelo)
        col_endpoints = list(localizador.nombres).index("ind__endpoints")

        positivos = [i for i, p in enumerate(predicciones) if p["vulnerable"]]
        lineas = localizador.lineas_relevantes([(casos[i][2], casos[i][1].tipo_archivo) for i in positivos])
        for i, j in zip(positivos, lineas):
            s, a, f = casos[i]
            p = predicciones[i]
            pendiente = p["estado"] == PENDIENTE_REVISION
            linea = f.lineas[j] if j is not None else f.inicio
            patrones, terminos = localizador.explicar(X[i])
            expuesto = X[i, col_endpoints] > 0
            nivel, justificacion = severidad(p["cwe"], a.tipo_archivo, expuesto, pendiente=pendiente)
            datos = info(None if pendiente else p["cwe"])
            nombre_cwe = modelo.mapeo.get(p["cwe"], ("", "", ""))[2]
            hallazgo = {
                "servicio": s.nombre,
                "archivo": a.relativa,
                "ruta_en_proyecto": a.ruta.relative_to(raiz).as_posix(),
                "linea": linea,
                "fragmento": {"nombre": f.nombre, "linea_inicio": f.inicio, "linea_fin": f.fin},
                "tipo_archivo": a.tipo_archivo,
                "descripcion": datos["titulo"],
                "evidencia": {
                    "codigo": textos_archivo[a.ruta][linea - 1].strip()[:240] if linea <= len(textos_archivo[a.ruta]) else "",
                    "contexto": _contexto(textos_archivo[a.ruta], linea),
                    "patrones": patrones,
                    "terminos_relevantes": terminos,
                },
                "owasp2025": None, "api2023": None,
                "cwe": None if pendiente else {"id": p["cwe"], "nombre": nombre_cwe},
                "cwe_sugerido": {"id": p["cwe"], "nombre": nombre_cwe} if pendiente else None,
                "confianza": round(p["prob_vulnerable"], 3),
                "confianza_categoria": round(p["prob_cwe"], 3),
                "severidad": nivel,
                "justificacion_severidad": justificacion,
                "recomendacion": datos["recomendacion"],
                "estado": PENDIENTE_REVISION if pendiente else REQUIERE_VERIFICACION,
                "requiere_revision_manual": bool(datos["revision_manual"]),
            }
            if p["owasp2025"] and "owasp2025" in estandares:
                hallazgo["owasp2025"] = {"codigo": p["owasp2025"], "nombre": OWASP_2025[p["owasp2025"]]}
            if p["api2023"] and "api2023" in estandares:
                hallazgo["api2023"] = {"codigo": p["api2023"], "nombre": API_2023[p["api2023"]]}
            # con un filtro de estándares, se descartan hallazgos clasificados que no
            # tienen ninguna etiqueta del estándar pedido (los pendientes se conservan)
            if not pendiente and not (hallazgo["owasp2025"] or hallazgo["api2023"]):
                continue
            hallazgos.append(hallazgo)

    # un mismo patrón puede aparecer en varios fragmentos (por ejemplo, un campo de la
    # clase incluido en la cabecera de cada método): se conserva el de mayor confianza
    unicos = {}
    for h in hallazgos:
        clave = (h["servicio"], h["archivo"], h["linea"], (h["cwe"] or h["cwe_sugerido"])["id"])
        if clave not in unicos or h["confianza"] > unicos[clave]["confianza"]:
            unicos[clave] = h
    hallazgos = sorted(unicos.values(), key=lambda h: (ORDEN_SEVERIDAD[h["severidad"]], h["estado"] != REQUIERE_VERIFICACION,
                                                        -h["confianza"], h["servicio"], h["archivo"], h["linea"]))
    hallazgos = [{"id": f"VM-{n:03d}", **h} for n, h in enumerate(hallazgos, 1)]

    return _resultado(raiz, servicios, casos, hallazgos, modelo, estandares, time.time() - t0)


def _conteo(hallazgos, clave):
    c = {}
    for h in hallazgos:
        v = clave(h)
        if v:
            c[v] = c.get(v, 0) + 1
    return c


def _resultado(raiz, servicios, casos, hallazgos, modelo, estandares, segundos):
    por_servicio = _conteo(hallazgos, lambda h: h["servicio"])
    fragmentos_por_servicio = _conteo([{"s": s.nombre} for s, _, _ in casos], lambda x: x["s"])
    cat_owasp = _conteo(hallazgos, lambda h: h["owasp2025"] and h["owasp2025"]["codigo"])
    cat_api = _conteo(hallazgos, lambda h: h["api2023"] and h["api2023"]["codigo"])
    evaluables = set(modelo.metadatos.get("etiquetas_evaluables", list(OWASP_2025) + list(API_2023)))

    def categorias(catalogo, conteo):
        return [{"codigo": c, "nombre": n, "hallazgos": conteo.get(c, 0),
                 "evaluada": c in evaluables and c not in NO_EVALUADAS,
                 "motivo_no_evaluada": NO_EVALUADAS.get(c)} for c, n in catalogo.items()]

    return {
        "herramienta": {
            "nombre": "VulnMiner", "version": __version__,
            "modelo": {
                "deteccion": modelo.metadatos.get("deteccion"),
                "tipificacion": modelo.metadatos.get("tipificacion"),
                "fecha_entrenamiento": modelo.metadatos.get("fecha_entrenamiento"),
                "umbral_vulnerable": modelo.umbral_vulnerable,
                "umbral_categoria": modelo.umbral_categoria,
            },
        },
        "proyecto": {
            "nombre": raiz.name,
            "ruta": str(raiz),
            "fecha_analisis": datetime.now().isoformat(timespec="seconds"),
            "estandares": [ESTANDARES[e] for e in estandares],
            "duracion_segundos": round(segundos, 2),
        },
        "resumen": {
            # la raíz del proyecto (docker-compose.yml, configuración común) no cuenta como servicio
            "microservicios": sum(1 for s in servicios if s.relativa != ".") or len(servicios),
            "archivos_analizados": sum(len(s.archivos) for s in servicios),
            "archivos_no_soportados": sum(len(s.no_soportados) for s in servicios),
            "fragmentos_analizados": len(casos),
            "hallazgos": len(hallazgos),
            "por_severidad": {k: v for k, v in sorted(_conteo(hallazgos, lambda h: h["severidad"]).items(),
                                                      key=lambda kv: ORDEN_SEVERIDAD[kv[0]])},
            "por_estado": _conteo(hallazgos, lambda h: h["estado"]),
        },
        "microservicios": [{
            "nombre": s.nombre,
            "ruta": s.relativa,
            "es_raiz_del_proyecto": s.relativa == "." and len(servicios) > 1,
            "tecnologias": s.tecnologias,
            "lenguajes": sorted(s.lenguajes),
            "archivos_analizados": len(s.archivos),
            "fragmentos_analizados": fragmentos_por_servicio.get(s.nombre, 0),
            "archivos_no_soportados": s.no_soportados,
            "hallazgos": por_servicio.get(s.nombre, 0),
        } for s in servicios],
        "categorias": {
            "owasp2025": categorias(OWASP_2025, cat_owasp) if "owasp2025" in estandares else [],
            "api2023": categorias(API_2023, cat_api) if "api2023" in estandares else [],
        },
        "aviso": ("Los hallazgos son potenciales y deben verificarse. La confianza indica la certeza del modelo "
                  "sobre la presencia del patrón, no la gravedad. Las categorías de autorización a nivel de "
                  "objeto o función, lógica de negocio y monitoreo requieren validación dinámica o revisión manual."),
        "hallazgos": hallazgos,
    }
