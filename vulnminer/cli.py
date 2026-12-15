"""
Interfaz de línea de comandos de VulnMiner (RF07).

    vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes

Usa el modelo ya entrenado (models/modelo.joblib); no vuelve a entrenar.

Modo CI (pipeline DevSecOps del Parcial II):

    vulnminer scan . --changed-files cambios.txt --policy security/politica.yml \\
        --commit "$COMMIT" --pr "$PR" --author "$AUTOR" --source "$ORIGEN" --target "$DESTINO"

Códigos de salida: 0 sin hallazgos bloqueantes, 1 hallazgos bloqueantes,
2 el análisis no se pudo completar (bloqueo preventivo).
"""

import argparse
import os
import sys
from pathlib import Path

from vulnminer import __version__

FORMATOS = {"json", "html"}
SALIDA_ERROR = 2


class ErrorCLI(Exception):
    """Error que impide completar el análisis; se reporta con código 2."""


def _lista(valor, validos, nombre):
    elementos = [v.strip().lower() for v in valor.split(",") if v.strip()]
    invalidos = [v for v in elementos if v not in validos]
    if invalidos or not elementos:
        raise argparse.ArgumentTypeError(
            f"{nombre} no válido: {', '.join(invalidos) or valor}. Opciones: {', '.join(sorted(validos))}")
    return elementos


def _parser():
    from vulnminer.analisis import ESTANDARES

    p = argparse.ArgumentParser(
        prog="vulnminer",
        description="Análisis de seguridad de proyectos de microservicios con un modelo de minería de datos "
                    "(OWASP Top 10:2025 y OWASP API Security Top 10:2023).",
        epilog="Códigos de salida de 'scan': 0 sin hallazgos bloqueantes, 1 hallazgos bloqueantes, "
               "2 el análisis no se pudo completar.")
    p.add_argument("--version", action="version", version=f"VulnMiner {__version__}")
    sub = p.add_subparsers(dest="comando", required=True)

    scan = sub.add_parser("scan", help="analiza un proyecto de microservicios")
    scan.add_argument("ruta", nargs="?", default=".", help="directorio raíz del proyecto (por defecto, el actual)")
    scan.add_argument("--standards", default="owasp2025,api2023",
                      type=lambda v: _lista(v, set(ESTANDARES), "Estándar"),
                      help="estándares a reportar: owasp2025, api2023 (por defecto, ambos)")
    scan.add_argument("--format", default="json,html", type=lambda v: _lista(v, FORMATOS, "Formato"),
                      help="formatos de reporte: json, html (por defecto, ambos)")
    scan.add_argument("--output", default="./reportes", help="carpeta de los reportes (por defecto, ./reportes)")
    scan.add_argument("--threshold", type=float, default=None,
                      help="umbral de probabilidad para reportar un hallazgo (por defecto, el guardado en el modelo)")
    scan.add_argument("--include-tests", action="store_true", help="analizar también el código de pruebas")
    scan.add_argument("--max-console", type=int, default=20,
                      help="número máximo de hallazgos detallados en consola (por defecto, 20; 0 = todos)")
    scan.add_argument("--model", default=None, help="ruta de un modelo serializado alternativo")

    ci = scan.add_argument_group("modo CI (pipeline DevSecOps)")
    ci.add_argument("--changed-files", default=None,
                    help="archivo con las rutas cambiadas (una por línea, relativas a la raíz, como las da "
                         "'git diff --name-only'): se descubren todos los microservicios, pero solo se "
                         "analizan esos archivos")
    ci.add_argument("--policy", default=None,
                    help="política YAML que decide qué hallazgos bloquean y qué rutas se excluyen "
                         "(por defecto: bloquean los Críticos y Altos clasificados)")
    ci.add_argument("--commit", default=None, help="SHA del commit analizado")
    ci.add_argument("--pr", default=None, help="número del pull request")
    ci.add_argument("--author", default=None, help="autor del pull request")
    ci.add_argument("--source", default=None, help="rama de origen")
    ci.add_argument("--target", default=None, help="rama de destino")

    sub.add_parser("info", help="muestra el modelo cargado y las categorías evaluadas")
    return p


def _cargar_modelo(ruta=None):
    """Verifica el SHA-256 y carga el modelo. Devuelve (modelo, sha256 o None)."""
    from vulnminer.modelo import RUTA_MODELO, ErrorIntegridad, ModeloVulnMiner, verificar_integridad

    ruta = Path(ruta) if ruta else RUTA_MODELO
    if not ruta.is_file():
        raise ErrorCLI(f"no se encontró el modelo en {ruta}. Ejecute 'python scripts/entrenar.py' "
                       f"en el repositorio de VulnMiner")
    try:
        huella = verificar_integridad(ruta)
    except ErrorIntegridad as e:
        raise ErrorCLI(f"integridad del modelo: {e}") from e
    if huella is None:
        print(f"Aviso: no hay SHA-256 registrado para {ruta.name}; no se verificó su integridad.", file=sys.stderr)
    try:
        modelo = ModeloVulnMiner.cargar(ruta)
    except Exception as e:
        raise ErrorCLI(f"no se pudo cargar el modelo {ruta.name} ({type(e).__name__}: {e}); revise que las "
                       f"versiones instaladas sean las de pyproject.toml") from e
    return modelo, huella


def _contexto(args, archivos_cambiados=None):
    """Datos del commit y del PR que exige el reporte del pipeline."""
    repo = os.environ.get("GITHUB_REPOSITORY")
    servidor, run = os.environ.get("GITHUB_SERVER_URL"), os.environ.get("GITHUB_RUN_ID")
    return {
        "modo": "diff" if args.changed_files else "completo",
        "commit": args.commit,
        "pull_request": args.pr,
        "autor": args.author,
        "rama_origen": args.source,
        "rama_destino": args.target,
        "repositorio": repo,
        "url_run": f"{servidor}/{repo}/actions/runs/{run}" if repo and servidor and run else None,
        "archivos_cambiados": archivos_cambiados,
    }


def _ruta_segura(ruta):
    base = os.path.realpath(os.getcwd())
    real = os.path.realpath(os.path.join(base, ruta))
    if real != base and not real.startswith(base + os.sep):
        raise ErrorCLI(f"la ruta {ruta} queda fuera del directorio de trabajo")
    return Path(real)


def _leer_cambios(ruta):
    try:
        texto = _ruta_segura(ruta).read_text(encoding="utf-8")
    except OSError as e:
        raise ErrorCLI(f"no se pudo leer --changed-files {ruta}: {e.strerror or e}") from e
    cambios = []
    for linea in texto.splitlines():
        linea = linea.strip().replace("\\", "/")
        while linea.startswith("./"):
            linea = linea[2:]
        if linea:
            cambios.append(linea)
    return cambios


def _escribir_reportes(resultado, salida, formatos):
    from vulnminer.reportes import guardar_html, guardar_json

    salida = _ruta_segura(salida)
    salida.mkdir(parents=True, exist_ok=True)
    generados = []
    if "json" in formatos:
        guardar_json(resultado, salida / "analisis.json")
        generados.append(salida / "analisis.json")
    if "html" in formatos and "proyecto" in resultado:
        guardar_html(resultado, salida / "analisis.html")
        generados.append(salida / "analisis.html")
    return generados


def comando_scan(args):
    from vulnminer import politica as pol
    from vulnminer.analisis import analizar
    from vulnminer.reportes import consola, veredicto

    raiz = Path(args.ruta)
    if not raiz.is_dir():
        raise ErrorCLI(f"{raiz} no es un directorio")
    if args.threshold is not None and not 0 < args.threshold < 1:
        raise ErrorCLI("--threshold debe estar entre 0 y 1")

    try:
        politica = pol.cargar(args.policy, raiz)
    except pol.ErrorPolitica as e:
        raise ErrorCLI(f"política: {e}") from e
    cambios = _leer_cambios(args.changed_files) if args.changed_files else None
    contexto = _contexto(args, cambios)

    modelo, huella = _cargar_modelo(args.model)
    print(f"Analizando {raiz.resolve()} ...", file=sys.stderr)
    resultado = analizar(raiz, modelo, estandares=args.standards, umbral=args.threshold,
                         incluir_tests=args.include_tests,
                         excluir=lambda r: pol.excluida(r, politica),
                         solo=set(cambios) if cambios is not None else None)
    resultado["herramienta"]["modelo"]["sha256"] = huella
    codigo = pol.evaluar(resultado, politica)
    # el veredicto y el contexto del PR van primero en el JSON: es lo que lee el pipeline
    resultado = {"herramienta": resultado.pop("herramienta"), "resultado": resultado.pop("resultado"),
                 "contexto": contexto, **resultado}

    generados = _escribir_reportes(resultado, args.output, args.format)
    consola(resultado, [g.as_posix() for g in generados], maximo=args.max_console or None)
    veredicto(resultado)
    return codigo


def comando_info(args):
    from vulnminer.catalogo import API_2023, NO_EVALUADAS, OWASP_2025

    modelo, huella = _cargar_modelo()
    md = modelo.metadatos
    print(f"VulnMiner {__version__}")
    print(f"Detección:    {md['deteccion']['algoritmo']} {md['deteccion']['hiperparametros']}")
    print(f"Tipificación: {md['tipificacion']['algoritmo']} {md['tipificacion']['hiperparametros']}")
    print(f"Entrenado el {md['fecha_entrenamiento']} con {md['registros_entrenamiento']} registros")
    print(f"Umbrales: detección {modelo.umbral_vulnerable}, categoría {modelo.umbral_categoria}")
    print(f"SHA-256 del modelo: {huella or 'no registrado'}")
    print("Tipos de archivo: Java, Python, TypeScript, JavaScript, application.yml/.properties, "
          "Dockerfile, docker-compose, OpenAPI (yml/json), pom.xml, requirements.txt, package.json")
    print(f"Peso de los indicadores de seguridad: {md.get('peso_indicadores', 1)}")
    evaluables = set(md["etiquetas_evaluables"])
    for titulo, catalogo in (("OWASP Top 10:2025", OWASP_2025), ("OWASP API Security Top 10:2023", API_2023)):
        print(f"\n{titulo}")
        for codigo, nombre in catalogo.items():
            estado = "evaluada" if codigo in evaluables else f"NO EVALUADA - {NO_EVALUADAS.get(codigo, '')}"
            print(f"  {codigo:<11} {nombre}  [{estado}]")
    return 0


def _reportar_error(args, motivo):
    """Ante un error, deja igual un JSON con resultado ERROR para el pipeline y Telegram."""
    print(f"Error: {motivo}", file=sys.stderr)
    if getattr(args, "comando", None) != "scan" or "json" not in args.format:
        return
    from vulnminer.politica import resultado_error

    try:
        cambios = _leer_cambios(args.changed_files) if args.changed_files else None
    except ErrorCLI:
        cambios = None
    try:
        _escribir_reportes(resultado_error(motivo, _contexto(args, cambios)), args.output, ["json"])
    except (OSError, ErrorCLI) as e:   # p. ej., --output fuera del directorio de trabajo: igual sale con 2
        print(f"Error: tampoco se pudo escribir el reporte de error: {e}", file=sys.stderr)


def main(argv=None):
    for flujo in (sys.stdout, sys.stderr):
        try:
            flujo.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = _parser().parse_args(argv)   # argparse ya sale con código 2 si los argumentos no son válidos
    try:
        codigo = {"scan": comando_scan, "info": comando_info}[args.comando](args)
    except ErrorCLI as e:
        _reportar_error(args, str(e))
        codigo = SALIDA_ERROR
    except KeyboardInterrupt:
        _reportar_error(args, "análisis interrumpido")
        codigo = SALIDA_ERROR
    except Exception as e:   # cualquier fallo inesperado bloquea de forma preventiva, nunca aprueba
        _reportar_error(args, f"{type(e).__name__}: {e}")
        codigo = SALIDA_ERROR
    sys.exit(codigo)


if __name__ == "__main__":
    main()
