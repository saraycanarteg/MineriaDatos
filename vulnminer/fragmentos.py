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
_NOMBRE_METODO = re.compile(r"(\w+)\s*\(")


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

def fragmentar(texto, tipo_archivo):
    lineas = texto.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if lineas and lineas[-1] == "":
        lineas.pop()
    if not any(l.strip() for l in lineas):
        return []
    if tipo_archivo not in ("java", "python"):
        return _completo(lineas)
    fragmentos = _fragmentar_java(lineas) if tipo_archivo == "java" else _fragmentar_python(lineas)
    if len(fragmentos) <= 1 and len(lineas) <= MAX_LINEAS * 2:
        return _completo(lineas)
    return fragmentos
