"""
Descubrimiento de microservicios y de los archivos que se analizarán (RF06).

Un microservicio es un directorio, por debajo de la raíz del proyecto, que
contiene un archivo marcador de proyecto (pom.xml, package.json,
requirements.txt, Dockerfile...). Si hay marcadores anidados, manda el
directorio más cercano a la raíz: en `user-service/frontend/package.json`, el
servicio es `user-service`. Los archivos que no pertenecen a ningún servicio
(por ejemplo, el docker-compose.yml de la raíz) se asignan al proyecto.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

MARCADORES = {
    "pom.xml", "build.gradle", "build.gradle.kts", "package.json", "requirements.txt",
    "pyproject.toml", "setup.py", "Pipfile", "Dockerfile", "go.mod",
}
IGNORAR = {
    ".git", ".svn", ".hg", "node_modules", "target", "build", "dist", "out", ".venv", "venv", "env",
    "__pycache__", ".idea", ".vscode", ".mvn", ".gradle", ".pytest_cache", ".mypy_cache", "coverage",
    "site-packages", ".tox", "reportes",
}
NO_SOPORTADOS = {".go": "Go", ".kt": "Kotlin", ".cs": "C#", ".rb": "Ruby", ".php": "PHP"}
LENGUAJE = {"java": "Java", "python": "Python", "typescript": "TypeScript", "javascript": "JavaScript"}
_RUTA_TEST = re.compile(r"(^|/)(src/test|tests?|__tests__|e2e)(/|$)|(^|/)test_[^/]*\.py$|Tests?\.java$|"
                        r"\.(spec|test|e2e-spec)\.[cm]?[jt]sx?$")
# archivos de herramientas de construcción o generados, que no son código del servicio
_JS_EXCLUIDOS = re.compile(r"\.d\.ts$|\.min\.js$|^\.?\w*rc\.[cm]?js$|"
                           r"^(jest|webpack|vite|vitest|rollup|babel|eslint|prettier|tailwind|postcss|karma|"
                           r"next|nuxt|tsup|commitlint|lint-staged|nodemon|playwright|cypress)\b[\w.-]*\.[cm]?[jt]s$")
_NOMBRE_OPENAPI = re.compile(r"^(openapi|swagger|api-docs|api-spec|apispec)[\w.-]*\.(ya?ml|json)$|"
                             r"\.(openapi|swagger)\.(ya?ml|json)$")
_CONTENIDO_OPENAPI = re.compile(r"^\s*[\"']?(openapi|swagger)[\"']?\s*:\s*[\"']?\d", re.MULTILINE)
MAX_BYTES = 1_000_000


@dataclass
class Archivo:
    ruta: Path              # absoluta
    relativa: str           # relativa a la raíz del servicio, con '/'
    tipo_archivo: str       # java, python, typescript, javascript, yml, properties, dockerfile,
                            # compose, pom, requirements, package, openapi


@dataclass
class Microservicio:
    nombre: str
    ruta: Path
    relativa: str
    tecnologias: list = field(default_factory=list)
    lenguajes: set = field(default_factory=set)
    archivos: list = field(default_factory=list)
    no_soportados: list = field(default_factory=list)


def _es_openapi(ruta: Path):
    """Reconoce una definición OpenAPI/Swagger por su contenido (primeros 4 KB)."""
    try:
        with open(ruta, encoding="utf-8", errors="ignore") as f:
            return bool(_CONTENIDO_OPENAPI.search(f.read(4096)))
    except OSError:
        return False


def tipo_de_archivo(ruta: Path):
    """Tipo de archivo que entiende el modelo, o None si no se analiza."""
    nombre = ruta.name.lower()
    sufijo = ruta.suffix.lower()
    if sufijo == ".java":
        return "java"
    if sufijo == ".py":
        return "python"
    if sufijo in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"):
        if _JS_EXCLUIDOS.search(nombre):
            return None
        return "typescript" if "ts" in sufijo else "javascript"
    if nombre == "dockerfile" or nombre.startswith("dockerfile.") or nombre.endswith(".dockerfile"):
        return "dockerfile"
    if nombre == "pom.xml":
        return "pom"
    if nombre == "package.json":
        return "package"
    if re.fullmatch(r"requirements[\w.-]*\.txt", nombre):
        return "requirements"
    if _NOMBRE_OPENAPI.search(nombre):
        return "openapi"
    if sufijo in (".yml", ".yaml"):
        if nombre.startswith(("docker-compose", "compose")):
            return "compose"
        if _es_openapi(ruta):
            return "openapi"
        if nombre.startswith(("application", "bootstrap")):
            return "yml"
        return None
    if sufijo == ".json" and nombre not in ("package-lock.json", "tsconfig.json") and _es_openapi(ruta):
        return "openapi"
    if sufijo == ".properties" and nombre.startswith(("application", "bootstrap")):
        return "properties"
    return None


def _tecnologias(ruta: Path):
    """Reconoce el framework a partir de los archivos de dependencias del servicio."""
    def leer(nombre):
        p = ruta / nombre
        try:
            return p.read_text(encoding="utf-8", errors="ignore").lower() if p.is_file() else ""
        except OSError:
            return ""

    tec = []
    pom, gradle = leer("pom.xml"), leer("build.gradle") + leer("build.gradle.kts")
    if "spring-boot" in pom + gradle:
        tec.append("Spring Boot")
    elif pom or gradle:
        tec.append("Java (Maven/Gradle)")
    paquete = leer("package.json")
    if "@nestjs/core" in paquete:
        tec.append("NestJS")
    elif '"express"' in paquete:
        tec.append("Express")
    elif paquete:
        tec.append("Node.js")
    req = leer("requirements.txt") + leer("pyproject.toml") + leer("Pipfile")
    for nombre, clave in (("FastAPI", "fastapi"), ("Flask", "flask"), ("Django", "django")):
        if clave in req:
            tec.append(nombre)
    if (ruta / "Dockerfile").is_file():
        tec.append("Docker")
    return tec


def _recorrer(raiz: Path, excluir=None):
    """Recorre el proyecto; `excluir(ruta_relativa)` poda carpetas y archivos (política del pipeline)."""
    for actual, dirs, archivos in os.walk(raiz):
        actual = Path(actual)
        dirs[:] = sorted(d for d in dirs if d not in IGNORAR and not d.startswith(".")
                         and not (excluir and excluir((actual / d).relative_to(raiz).as_posix())))
        if excluir:
            archivos = [a for a in archivos if not excluir((actual / a).relative_to(raiz).as_posix())]
        yield actual, sorted(archivos)


def descubrir(raiz, incluir_tests=False, excluir=None):
    """Devuelve la lista de microservicios con sus archivos analizables."""
    raiz = Path(raiz).resolve()
    candidatos = []
    for carpeta, archivos in _recorrer(raiz, excluir):
        if carpeta != raiz and MARCADORES & set(archivos):
            if not any(c in carpeta.parents for c in candidatos):
                candidatos.append(carpeta)

    servicios = {c: Microservicio(c.name, c, c.relative_to(raiz).as_posix(), _tecnologias(c))
                 for c in candidatos}
    # archivos fuera de cualquier servicio: si la raíz es en sí un servicio (o no hay
    # subservicios) se trata como tal; si no, como "configuración del proyecto"
    nombre_raiz = raiz.name if not candidatos else f"{raiz.name} (raiz)"
    raiz_servicio = Microservicio(nombre_raiz, raiz, ".", _tecnologias(raiz))

    for carpeta, archivos in _recorrer(raiz, excluir):
        dueno = next((c for c in candidatos if c == carpeta or c in carpeta.parents), None)
        servicio = servicios[dueno] if dueno else raiz_servicio
        for nombre in archivos:
            ruta = carpeta / nombre
            relativa = ruta.relative_to(servicio.ruta).as_posix()
            if not incluir_tests and _RUTA_TEST.search(relativa):
                continue
            tipo = tipo_de_archivo(ruta)
            if tipo:
                try:
                    if ruta.stat().st_size > MAX_BYTES:
                        continue
                except OSError:
                    continue
                servicio.archivos.append(Archivo(ruta, relativa, tipo))
                if tipo in LENGUAJE:
                    servicio.lenguajes.add(LENGUAJE[tipo])
            elif ruta.suffix.lower() in NO_SOPORTADOS:
                servicio.no_soportados.append(relativa)
                servicio.lenguajes.add(NO_SOPORTADOS[ruta.suffix.lower()])

    resultado = list(servicios.values())
    if raiz_servicio.archivos or raiz_servicio.no_soportados or not resultado:
        resultado.append(raiz_servicio)
    return sorted(resultado, key=lambda s: (s.relativa == ".", s.nombre))
