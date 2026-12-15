"""
División de archivos en fragmentos con su ubicación en el archivo original (RF08).

El modelo se entrenó con fragmentos que contienen, en general, un único
manejador (un servlet de Benchmark o un endpoint de las plantillas). Para que
el código que se analiza tenga esa misma granularidad:

  * Los archivos de configuración y los archivos de código con una sola
    función o método se analizan completos.
  * Los archivos Java con varios métodos se dividen por miembros de la clase
    (métodos, constructores, clases internas). Cada fragmento conserva la
    cabecera: package, imports, anotaciones y declaración de la clase y sus
    campos, que dan contexto (por ejemplo, un RestTemplate o un secreto
    declarado como campo).
  * Los archivos Python con varias funciones se dividen con el módulo `ast` en
    funciones y clases de primer nivel, más un fragmento con las sentencias
    sueltas del módulo (configuración de la app, middlewares, arranque). Cada
    uno conserva los imports y las asignaciones del módulo.
  * Los archivos TypeScript y JavaScript se dividen por sentencias de primer
    nivel: las clases con varios métodos (controladores y servicios de NestJS)
    se parten por método conservando imports, decoradores y declaración de la
    clase; las funciones y los manejadores de Express (router.get(...)) son
    fragmentos propios, y las sentencias sueltas forman un fragmento de módulo.
  * Las definiciones OpenAPI largas se dividen por path, y cada fragmento
    conserva la cabecera (openapi, info, servers, security global); los
    components van en un fragmento aparte.

Cada fragmento guarda, para cada una de sus líneas, el número de línea del
archivo original, de modo que cualquier evidencia se puede ubicar.
"""

import ast
import re
from dataclasses import dataclass

MAX_LINEAS = 80
VENTANA = 60


@dataclass
class Fragmento:
    nombre: str
    codigo: str
    lineas: list   # número de línea original (1-based) de cada línea de `codigo`
    inicio: int    # primera línea propia del fragmento (sin la cabecera)
    fin: int


def _fragmento(nombre, texto_lineas, numeros, inicio, fin):
    return Fragmento(nombre, "\n".join(texto_lineas) + "\n", list(numeros), inicio, fin)


def _completo(lineas, nombre="archivo completo"):
    return [_fragmento(nombre, lineas, range(1, len(lineas) + 1), 1, len(lineas))]


def _ventanas(lineas):
    salida = []
    for i in range(0, len(lineas), VENTANA):
        bloque = lineas[i:i + VENTANA]
        salida.append(_fragmento(f"lineas {i + 1}-{i + len(bloque)}", bloque,
                                 range(i + 1, i + len(bloque) + 1), i + 1, i + len(bloque)))
    return salida


# ---------------------------------------------------------------------------
# Java
# ---------------------------------------------------------------------------

_CADENA = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_NOMBRE_METODO = re.compile(r"\b(\w+)\s*\(")


def _estructura_java(lineas):
    """Elimina cadenas y comentarios para contar llaves sin confundirse."""
    limpias, en_bloque = [], False
    for linea in lineas:
        s = _CADENA.sub('""', linea)
        salida, i = "", 0
        while i < len(s):
            if en_bloque:
                fin = s.find("*/", i)
                if fin == -1:
                    i = len(s)
                else:
                    en_bloque, i = False, fin + 2
            elif s.startswith("/*", i):
                en_bloque, i = True, i + 2
            elif s.startswith("//", i):
                break
            else:
                salida += s[i]
                i += 1
        limpias.append(salida)
    return limpias


def _fragmentar_java(lineas):
    estructura = _estructura_java(lineas)
    profundidad = 0
    apertura_clase = None
    cabecera = []           # índices (0-based) de líneas de cabecera
    pendientes = []         # líneas a profundidad 1 desde el último miembro
    miembros = []           # (inicio, fin) 0-based, inclusive
    inicio_miembro = None
    for i, s in enumerate(estructura):
        antes = profundidad
        profundidad += s.count("{") - s.count("}")
        if apertura_clase is None:
            if antes == 0 and profundidad >= 1:
                apertura_clase = i
            continue
        if antes == 1 and inicio_miembro is None:
            if profundidad >= 2:
                bloque = pendientes + [i]
                no_vacias = [k for k in bloque if lineas[k].strip()]
                inicio_miembro = no_vacias[0] if no_vacias else i
                pendientes = []
            elif ";" in s:
                cabecera.extend(k for k in pendientes + [i] if lineas[k].strip())
                pendientes = []
            else:
                pendientes.append(i)
        if inicio_miembro is not None and profundidad <= 1:
            miembros.append((inicio_miembro, i))
            inicio_miembro = None
        if profundidad <= 0:
            break

    if apertura_clase is None or not miembros:
        return _completo(lineas) if len(lineas) <= MAX_LINEAS * 2 else _ventanas(lineas)

    base = list(range(apertura_clase + 1)) + cabecera
    fragmentos = []
    for ini, fin in miembros:
        indices = base + list(range(ini, fin + 1))
        texto = [lineas[k] for k in indices] + ["}"]
        numeros = [k + 1 for k in indices] + [fin + 1]
        firma = " ".join(lineas[k].strip() for k in range(ini, min(fin, ini + 3) + 1))
        firma = re.sub(r"@\w+(\([^)]*\))?\s*", "", firma)
        m = _NOMBRE_METODO.search(firma)
        fragmentos.append(_fragmento(m.group(1) if m else f"linea {ini + 1}", texto, numeros, ini + 1, fin + 1))
    return fragmentos


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

def _inicio_nodo(nodo):
    return min([d.lineno for d in getattr(nodo, "decorator_list", [])] + [nodo.lineno])


def _fragmentar_python(lineas):
    try:
        arbol = ast.parse("\n".join(lineas))
    except SyntaxError:
        return _ventanas(lineas)

    def rango(nodo):
        return list(range(_inicio_nodo(nodo), nodo.end_lineno + 1))

    cabecera, sueltas, unidades = [], [], []
    for nodo in arbol.body:
        if isinstance(nodo, (ast.Import, ast.ImportFrom)):
            cabecera += rango(nodo)
        elif isinstance(nodo, (ast.Assign, ast.AnnAssign)):
            cabecera += rango(nodo)
            sueltas += rango(nodo)
        elif isinstance(nodo, (ast.FunctionDef, ast.AsyncFunctionDef)):
            unidades.append((nodo.name, rango(nodo), []))
        elif isinstance(nodo, ast.ClassDef):
            r = rango(nodo)
            metodos = [n for n in nodo.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            if len(r) <= MAX_LINEAS or not metodos:
                unidades.append((nodo.name, r, []))  # clase pequeña: una unidad
            else:
                encabezado = list(range(_inicio_nodo(nodo), nodo.body[0].lineno))
                atributos = [k for n in nodo.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                             for k in rango(n)]
                for m in metodos:
                    unidades.append((f"{nodo.name}.{m.name}", rango(m), encabezado + atributos))
        elif not (isinstance(nodo, ast.Expr) and isinstance(getattr(nodo, "value", None), ast.Constant)):
            sueltas += rango(nodo)

    fragmentos = []
    if [k for k in sueltas if k not in cabecera]:
        numeros = sorted(set(cabecera + sueltas))
        fragmentos.append(_fragmento("nivel de modulo", [lineas[k - 1] for k in numeros], numeros,
                                     min(sueltas), max(sueltas)))
    for nombre, propias, contexto in unidades:
        numeros = sorted(set(cabecera + contexto)) + propias
        fragmentos.append(_fragmento(nombre, [lineas[k - 1] for k in numeros], numeros, propias[0], propias[-1]))
    return fragmentos or _completo(lineas)


# ---------------------------------------------------------------------------
# TypeScript y JavaScript (NestJS, Express)
# ---------------------------------------------------------------------------

_ABRE, _CIERRA = "{[(", "}])"
_RUTA_EXPRESS = re.compile(r"\b\w+\.(get|post|put|patch|delete|all|use)\s*\(\s*[\"'`]([^\"'`]*)")
_CLASE = re.compile(r"\bclass\s+(\w+)")
_FUNCION_NOMBRADA = re.compile(r"\bfunction\s*(?:\*\s*)?(\w+)|\b(?:const|let|var)\s+(\w+)\s*=")
_IMPORTACION = re.compile(r"^\s*(?:import\b|export\s+(?:\*|\{[^}]*\})\s+from\b)")
_REQUIRE = re.compile(r"\brequire\s*\(")
_DECLARACION_VARIABLE = re.compile(r"^\s*(export\s+)?(const|let|var)\b")


def _estructura_js(lineas):
    """
    Elimina cadenas y comentarios para contar llaves y paréntesis sin confundirse.
    Las plantillas de texto (`...`) pueden ocupar varias líneas, así que el estado
    se conserva de una línea a la siguiente.
    """
    salida, estado = [], None
    for linea in lineas:
        s, i, n = [], 0, len(linea)
        while i < n:
            c = linea[i]
            if estado == "bloque":
                fin = linea.find("*/", i)
                if fin == -1:
                    i = n
                else:
                    estado, i = None, fin + 2
            elif estado == "`":
                if c == "\\":
                    i += 2
                elif c == "`":
                    estado = None
                    s.append('""')
                    i += 1
                else:
                    i += 1
            elif linea.startswith("/*", i):
                estado, i = "bloque", i + 2
            elif linea.startswith("//", i):
                break
            elif c == "`":
                estado, i = "`", i + 1
            elif c in "\"'":
                j = i + 1
                while j < n and linea[j] != c:
                    j += 2 if linea[j] == "\\" else 1
                s.append('""')
                i = j + 1
            else:
                s.append(c)
                i += 1
        salida.append("".join(s))
    return salida


def _sentencias(estructura, desde, hasta):
    """
    Agrupa las líneas [desde, hasta) en sentencias del mismo nivel: una sentencia
    termina cuando, al final de una línea, se han cerrado todas las llaves,
    corchetes y paréntesis que abrió. Los decoradores (@Get(), @Module({...})) se
    unen a la sentencia que decoran. Devuelve una lista de (inicio, fin) inclusive.
    """
    sentencias, inicio, prof = [], None, 0
    for i in range(desde, hasta):
        s = estructura[i]
        if inicio is None:
            if not s.strip():
                continue
            inicio = i
        prof += sum(s.count(c) for c in _ABRE) - sum(s.count(c) for c in _CIERRA)
        if prof <= 0:
            prof = 0
            sentencias.append((inicio, i))
            inicio = None
    if inicio is not None:
        sentencias.append((inicio, hasta - 1))

    unidas, pendiente = [], None
    for ini, fin in sentencias:
        es_decorador = estructura[ini].lstrip().startswith("@") and estructura[fin].rstrip(" ;").endswith(")")
        if es_decorador:
            pendiente = ini if pendiente is None else pendiente
            continue
        unidas.append((ini if pendiente is None else pendiente, fin))
        pendiente = None
    if pendiente is not None:
        unidas.append((pendiente, sentencias[-1][1]))
    return unidas


def _sin_decoradores(estructura, ini, fin):
    """Texto de la sentencia a partir de su primera línea que no es un decorador."""
    k = ini
    while k < fin and estructura[k].lstrip().startswith("@") and estructura[k].rstrip().endswith(")"):
        k += 1
    return " ".join(estructura[j].strip() for j in range(k, fin + 1))


def _es_funcion(texto):
    """La sentencia define una función o un manejador con cuerpo propio."""
    antes = texto.split("{", 1)[0]
    return "{" in texto and ("=>" in texto or re.search(r"\bfunction\b", antes) is not None)


def _nombre_unidad(lineas, ini, fin, estructura):
    texto = " ".join(lineas[k].strip() for k in range(ini, min(fin, ini + 4) + 1))
    m = _RUTA_EXPRESS.search(texto)
    if m:
        return f"{m.group(1).upper()} {m.group(2)}"
    m = _FUNCION_NOMBRADA.search(_sin_decoradores(estructura, ini, fin))
    if m:
        return m.group(1) or m.group(2)
    return f"linea {ini + 1}"


def _miembros_clase(estructura, lineas, apertura, cierre):
    """Divide el cuerpo de una clase en métodos y en el resto (propiedades, constructor)."""
    metodos, resto = [], []
    for ini, fin in _sentencias(estructura, apertura + 1, cierre):
        texto = _sin_decoradores(estructura, ini, fin)
        firma = re.sub(r"^(public|private|protected|static|async|readonly|get|set|\s)+", "", texto)
        m = _NOMBRE_METODO.match(firma) or re.match(r"(\w+)\s*=\s*(async\s*)?\(", firma)
        nombre = m.group(1) if m else ""
        if m and nombre != "constructor" and "{" in texto:
            metodos.append((nombre, ini, fin))
        else:
            resto.extend(range(ini, fin + 1))
    return metodos, resto


def _fragmentar_js(lineas):
    estructura = _estructura_js(lineas)
    cabecera, sueltas, unidades = [], [], []
    for ini, fin in _sentencias(estructura, 0, len(lineas)):
        texto = _sin_decoradores(estructura, ini, fin)
        rango = list(range(ini, fin + 1))
        clase = _CLASE.search(texto.split("{", 1)[0])
        if (_IMPORTACION.search(texto) or _REQUIRE.search(texto)) and not _es_funcion(texto):
            cabecera += rango
        elif clase:
            apertura = next((k for k in range(ini, fin + 1) if "{" in estructura[k]
                             and not estructura[k].lstrip().startswith("@")), None)
            if apertura is None or apertura == fin:
                unidades.append((clase.group(1), rango, []))
                continue
            metodos, resto = _miembros_clase(estructura, lineas, apertura, fin)
            if len(metodos) <= 1:
                unidades.append((clase.group(1), rango, []))
            else:
                encabezado = list(range(ini, apertura + 1)) + resto
                for nombre, m_ini, m_fin in metodos:
                    unidades.append((f"{clase.group(1)}.{nombre}", list(range(m_ini, m_fin + 1)), encabezado))
        elif _es_funcion(texto):
            unidades.append((_nombre_unidad(lineas, ini, fin, estructura), rango, []))
        elif _DECLARACION_VARIABLE.search(texto):
            cabecera += rango
            sueltas += rango
        else:
            sueltas += rango

    fragmentos = []
    if [k for k in sueltas if k not in cabecera]:
        indices = sorted(set(cabecera + sueltas))
        fragmentos.append(_fragmento("nivel de modulo", [lineas[k] for k in indices], [k + 1 for k in indices],
                                     min(sueltas) + 1, max(sueltas) + 1))
    for nombre, propias, contexto in unidades:
        previas = sorted(set(cabecera + contexto) - set(propias))
        indices = previas + propias
        texto = [lineas[k] for k in indices]
        numeros = [k + 1 for k in indices]
        if contexto:  # método de una clase: se cierra la clase para que el fragmento sea legible
            texto.append("}")
            numeros.append(propias[-1] + 1)
        fragmentos.append(_fragmento(nombre, texto, numeros, propias[0] + 1, propias[-1] + 1))
    return fragmentos or _completo(lineas)


# ---------------------------------------------------------------------------
# Definiciones OpenAPI / Swagger
# ---------------------------------------------------------------------------

_CLAVE_PATHS = re.compile(r"^\s*[\"']?paths[\"']?\s*:")


def _fragmentar_openapi(lineas):
    """
    Una definición grande se divide por operación de primer nivel bajo `paths`
    (una ruta por fragmento). Cada fragmento conserva lo que precede a `paths`
    (versión, info, servidores y seguridad global), que da el contexto necesario.
    Lo que sigue a `paths` (components) forma un fragmento propio.
    """
    idx = next((i for i, l in enumerate(lineas) if _CLAVE_PATHS.match(l)), None)
    if idx is None:
        return _ventanas(lineas)

    def sangria(linea):
        return len(linea) - len(linea.lstrip())

    nivel = sangria(lineas[idx])
    fin = next((j for j in range(idx + 1, len(lineas)) if lineas[j].strip()
                and sangria(lineas[j]) <= nivel and lineas[j].strip()[0] not in "}]"), len(lineas))
    hijos = [j for j in range(idx + 1, fin) if lineas[j].strip() and lineas[j].strip()[0] not in "}]-#"]
    if not hijos:
        return _ventanas(lineas)
    nivel_ruta = min(sangria(lineas[j]) for j in hijos)
    inicios = [j for j in hijos if sangria(lineas[j]) == nivel_ruta]
    cabecera = list(range(idx + 1))
    fragmentos = []
    for k, ini in enumerate(inicios):
        final = (inicios[k + 1] if k + 1 < len(inicios) else fin) - 1
        propias = list(range(ini, final + 1))
        nombre = lineas[ini].strip().rstrip(":{ ").strip("\"'")
        indices = cabecera + propias
        fragmentos.append(_fragmento(nombre, [lineas[i] for i in indices], [i + 1 for i in indices],
                                     ini + 1, final + 1))
    resto = [j for j in range(fin, len(lineas)) if lineas[j].strip()]
    if resto:
        indices = cabecera + list(range(fin, len(lineas)))
        fragmentos.append(_fragmento("components", [lineas[i] for i in indices], [i + 1 for i in indices],
                                     fin + 1, len(lineas)))
    return fragmentos


# ---------------------------------------------------------------------------

LENGUAJES_FRAGMENTABLES = {"java", "python", "typescript", "javascript"}


def fragmentar(texto, tipo_archivo):
    lineas = texto.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if lineas and lineas[-1] == "":
        lineas.pop()
    if not any(l.strip() for l in lineas):
        return []
    if tipo_archivo == "openapi" and len(lineas) > MAX_LINEAS * 2:
        return _fragmentar_openapi(lineas)
    if tipo_archivo not in LENGUAJES_FRAGMENTABLES:
        return _completo(lineas)
    if tipo_archivo == "java":
        fragmentos = _fragmentar_java(lineas)
    elif tipo_archivo == "python":
        fragmentos = _fragmentar_python(lineas)
    else:
        fragmentos = _fragmentar_js(lineas)
    if len(fragmentos) <= 1 and len(lineas) <= MAX_LINEAS * 2:
        return _completo(lineas)
    return fragmentos
