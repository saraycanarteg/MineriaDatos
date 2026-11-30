# VulnMiner

Herramienta de minería de datos para clasificar posibles vulnerabilidades en proyectos de microservicios según OWASP Top 10:2025 y OWASP API Security Top 10:2023, desarrollada con la metodología SEMMA.

Laboratorio 1 de Desarrollo de Software Seguro, Universidad de las Fuerzas Armadas ESPE.

## Estado del avance

| Fase | Estado | Dónde está |
|---|---|---|
| 1. Sample | Completa | `scripts/descargar_fuentes.py`, `scripts/construir_dataset.py`, `notebooks/01_sample.ipynb`, `docs/fase1_sample.md` |
| 2. Explore | Completa | `notebooks/02_explore.ipynb`, `reports/figures/` |
| 3. Modify | Completa | `vulnminer/features.py`, `scripts/preprocesar.py`, `scripts/auditar_sesgo.py`, `notebooks/03_modify.ipynb` |
| 4. Model | Completa | `scripts/entrenar.py`, `vulnminer/modelo.py`, `notebooks/04_model.ipynb`, `models/modelo.joblib` |
| 5. Assess | Completa (falta la prueba funcional con la CLI) | `notebooks/05_assess.ipynb`, `reports/evaluacion/` |
| CLI y reportes | Completa (pendiente la prueba sobre un proyecto no visto) | `vulnminer/cli.py`, `vulnminer/analisis.py`, `vulnminer/reportes.py` |
| Tarea 1 (LIME) | Completa | `notebooks/06_tarea1_lime.ipynb`, `data/tarea1/`, `reports/tarea1/` |

## Estructura

```
data/
  dataset_vulnerabilidades.csv   dataset etiquetado (1541 registros)
  mapeo_cwe_owasp.csv            correspondencia CWE -> OWASP 2025 / API 2023
  processed/                     matrices de características y etiquetas por partición
  raw/                           repositorios fuente (no versionado, se descarga)
docs/                            documentación de cada fase
models/preprocesador.joblib      pipeline de preprocesamiento ajustado con train
models/modelo.joblib             modelo final: preprocesador, clasificadores, tabla CWE-OWASP y umbrales
notebooks/                       un notebook por fase SEMMA
reports/figures/                 gráficos generados por los notebooks
reports/modelo/                  comparación de algoritmos (fase Model)
reports/evaluacion/              métricas y predicciones sobre prueba (fase Assess)
scripts/                         construcción del dataset, preprocesamiento y entrenamiento
vulnminer/                       paquete reutilizable (catálogo OWASP, características y modelo)
```

## Instalación

Requiere Python 3.12 o superior y git.

```
python -m venv .venv
.venv\Scripts\activate          # en Linux o macOS: source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## Uso de la herramienta

Con el entorno activado, instalar el paquete en modo editable (una sola vez) para disponer del comando `vulnminer`:

```
pip install -e .
```

Desde la raíz del proyecto de microservicios que se quiere analizar:

```
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

| Opción | Descripción |
|---|---|
| `ruta` | Raíz del proyecto (por defecto, el directorio actual) |
| `--standards` | `owasp2025`, `api2023` o ambos |
| `--format` | `json`, `html` o ambos |
| `--output` | Carpeta de los reportes (`analisis.json`, `analisis.html`) |
| `--threshold` | Umbral de probabilidad para reportar (por defecto, el del modelo: 0.40) |
| `--include-tests` | Analizar también el código de pruebas (se omite por defecto) |
| `--max-console` | Hallazgos detallados en consola (por defecto, 20; 0 = todos) |

`vulnminer info` muestra el modelo cargado y qué categorías están evaluadas.

La herramienta descubre los microservicios por sus archivos de proyecto (`pom.xml`, `package.json`, `requirements.txt`, `Dockerfile`...) y analiza código Java y Python, `application.yml`/`.properties`, `Dockerfile`, `docker-compose.yml`, `pom.xml` y `requirements.txt`. Los archivos JavaScript y TypeScript se listan como no soportados por el modelo. Cada archivo se divide en métodos o funciones. Cada fragmento pasa por el modelo entrenado, sin volver a entrenar, y la línea de evidencia es la que más contribuye a la predicción según los coeficientes del modelo.

## Reproducir las fases 1 a 5

```
python scripts/descargar_fuentes.py    # clona OWASP Benchmark Java y Python en data/raw
python scripts/construir_dataset.py    # fase Sample: genera data/dataset_vulnerabilidades.csv
python scripts/preprocesar.py          # fase Modify: genera data/processed y models/preprocesador.joblib
python scripts/auditar_sesgo.py        # comprueba que el dataset no tenga atajos que revelen la etiqueta
python scripts/entrenar.py             # fase Model: compara algoritmos y genera models/modelo.joblib
```

Los notebooks se ejecutan desde la carpeta `notebooks/` y leen los archivos generados por estos scripts. Para volver a ejecutarlos todos:

```
cd notebooks
python -m jupyter nbconvert --to notebook --execute --inplace 01_sample.ipynb 02_explore.ipynb 03_modify.ipynb 04_model.ipynb 05_assess.ipynb 06_tarea1_lime.ipynb
```

Todos los procesos aleatorios usan la semilla 42, así que el resultado es idéntico en cada ejecución.

## Modelo

El modelo tiene dos etapas aprendidas de los datos:

1. **Detección**: regresión logística (`C = 100`) que estima la probabilidad de que el fragmento sea vulnerable.
2. **Tipificación**: Random Forest que identifica el CWE del fragmento.

Las categorías OWASP Top 10:2025 y API Security Top 10:2023 se derivan del CWE con `data/mapeo_cwe_owasp.csv`. Si la confianza en el CWE es menor que 0.45, el hallazgo queda como *pendiente de revisión*. Resultados sobre la partición de prueba:

| Métrica | Valor |
|---|---|
| Detección: F1 / precisión / recall | 0.815 / 0.783 / 0.850 |
| Detección: AUC-ROC | 0.913 |
| Tipificación CWE: exactitud / F1 macro | 0.916 / 0.885 |
| OWASP multietiqueta: F1 micro / macro (estricto) | 0.648 / 0.476 |

Uso desde Python:

```python
from vulnminer.modelo import ModeloVulnMiner
modelo = ModeloVulnMiner.cargar()
modelo.predecir([codigo], "java")   # tipos: java, python, yml, properties, dockerfile, compose, pom, requirements
```
