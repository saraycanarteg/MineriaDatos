"""
Interfaz de línea de comandos de VulnMiner (RF07).

    vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes

Usa el modelo ya entrenado (models/modelo.joblib); no vuelve a entrenar.
"""

import argparse
import sys
from pathlib import Path

from vulnminer import __version__

FORMATOS = {"json", "html"}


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
                    "(OWASP Top 10:2025 y OWASP API Security Top 10:2023).")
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

    sub.add_parser("info", help="muestra el modelo cargado y las categorías evaluadas")
    return p


def _cargar_modelo(ruta=None):
    from vulnminer.modelo import RUTA_MODELO, ModeloVulnMiner

    ruta = Path(ruta) if ruta else RUTA_MODELO
    if not ruta.is_file():
        sys.exit(f"Error: no se encontró el modelo en {ruta}. Ejecute 'python scripts/entrenar.py' "
                 f"en el repositorio de VulnMiner.")
    return ModeloVulnMiner.cargar(ruta)


def comando_scan(args):
    from vulnminer.analisis import analizar
    from vulnminer.reportes import consola, guardar_html, guardar_json

    raiz = Path(args.ruta)
    if not raiz.is_dir():
        sys.exit(f"Error: {raiz} no es un directorio.")
    if args.threshold is not None and not 0 < args.threshold < 1:
        sys.exit("Error: --threshold debe estar entre 0 y 1.")

    modelo = _cargar_modelo(args.model)
    print(f"Analizando {raiz.resolve()} ...", file=sys.stderr)
    resultado = analizar(raiz, modelo, estandares=args.standards, umbral=args.threshold,
                         incluir_tests=args.include_tests)

    salida = Path(args.output)
    salida.mkdir(parents=True, exist_ok=True)
    generados = []
    if "json" in args.format:
        guardar_json(resultado, salida / "analisis.json")
        generados.append(salida / "analisis.json")
    if "html" in args.format:
        guardar_html(resultado, salida / "analisis.html")
        generados.append(salida / "analisis.html")
    consola(resultado, [g.as_posix() for g in generados], maximo=args.max_console or None)


def comando_info(args):
    from vulnminer.catalogo import API_2023, NO_EVALUADAS, OWASP_2025

    modelo = _cargar_modelo()
    md = modelo.metadatos
    print(f"VulnMiner {__version__}")
    print(f"Detección:    {md['deteccion']['algoritmo']} {md['deteccion']['hiperparametros']}")
    print(f"Tipificación: {md['tipificacion']['algoritmo']} {md['tipificacion']['hiperparametros']}")
    print(f"Entrenado el {md['fecha_entrenamiento']} con {md['registros_entrenamiento']} registros")
    print(f"Umbrales: detección {modelo.umbral_vulnerable}, categoría {modelo.umbral_categoria}")
    print("Tipos de archivo: Java, Python, TypeScript, JavaScript, application.yml/.properties, "
          "Dockerfile, docker-compose, OpenAPI (yml/json), pom.xml, requirements.txt, package.json")
    print(f"Peso de los indicadores de seguridad: {md.get('peso_indicadores', 1)}")
    evaluables = set(md["etiquetas_evaluables"])
    for titulo, catalogo in (("OWASP Top 10:2025", OWASP_2025), ("OWASP API Security Top 10:2023", API_2023)):
        print(f"\n{titulo}")
        for codigo, nombre in catalogo.items():
            estado = "evaluada" if codigo in evaluables else f"NO EVALUADA - {NO_EVALUADAS.get(codigo, '')}"
            print(f"  {codigo:<11} {nombre}  [{estado}]")


def main(argv=None):
    for flujo in (sys.stdout, sys.stderr):
        try:
            flujo.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = _parser().parse_args(argv)
    {"scan": comando_scan, "info": comando_info}[args.comando](args)


if __name__ == "__main__":
    main()
