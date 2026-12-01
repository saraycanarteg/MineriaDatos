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
| 5. Assess | Completa, con la prueba funcional de la CLI (sección 8) | `notebooks/05_assess.ipynb`, `reports/evaluacion/`, `reports/prueba_funcional/` |
| CLI y reportes | Completa | `vulnminer/cli.py`, `vulnminer/analisis.py`, `vulnminer/reportes.py` |
| Informe técnico | Completo | `docs/informe_tecnico.md` |
| Guía de la demostración | Completa | `docs/guia_demostracion.md` |
| Tarea 1 (LIME) | Completa | `notebooks/06_tarea1_lime.ipynb`, `data/tarea1/`, `reports/tarea1/` |

## Estructura

```
data/
  dataset_vulnerabilidades.csv   dataset etiquetado (2383 registros)
  mapeo_cwe_owasp.csv            correspondencia CWE -> OWASP 2025 / API 2023
  processed/                     matrices de características y etiquetas por partición
  raw/                           repositorios fuente (no versionado, se descarga)
  tarea1/                        fragmentos de la Tarea 1
docs/                            documentación de la fase Sample, informe técnico y guía de la demostración
ejemplos/proyecto-prueba/        proyecto de microservicios con vulnerabilidades sembradas (no usado en el entrenamiento)
models/preprocesador.joblib      pipeline de preprocesamiento ajustado con train
models/modelo.joblib             modelo final: preprocesador, clasificadores, tabla CWE-OWASP y umbrales
notebooks/                       un notebook por fase SEMMA, más el de la Tarea 1
reports/figures/                 gráficos generados por los notebooks
reports/modelo/                  comparación de algoritmos (fase Model)
reports/evaluacion/              métricas y predicciones sobre prueba (fase Assess)
reports/prueba_funcional/        reportes de la CLI sobre el proyecto de prueba y su comparación con lo sembrado
reports/tarea1/                  resultados de la Tarea 1
scripts/                         construcción del dataset, plantillas, preprocesamiento, entrenamiento y prueba funcional
vulnminer/                       paquete de la herramienta (catálogo OWASP, características, modelo, análisis, CLI y reportes)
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
| `--threshold` | Umbral de probabilidad para reportar (por defecto, el del modelo: 0.55) |
| `--include-tests` | Analizar también el código de pruebas (se omite por defecto) |
| `--max-console` | Hallazgos detallados en consola (por defecto, 20; 0 = todos) |

`vulnminer info` muestra el modelo cargado y qué categorías están evaluadas.

La herramienta descubre los microservicios por sus archivos de proyecto (`pom.xml`, `package.json`, `requirements.txt`, `Dockerfile`...) y analiza código Java, Python, TypeScript y JavaScript, `application.yml`/`.properties`, `Dockerfile`, `docker-compose.yml`, definiciones OpenAPI (`openapi.yml`, `swagger.json`...), `pom.xml`, `requirements.txt` y `package.json`. Los archivos de código se dividen en métodos o funciones; los de configuración se analizan completos. Cada fragmento pasa por el modelo entrenado, sin volver a entrenar, y la línea de evidencia es la que más contribuye a la predicción según los coeficientes del modelo.

Para probarla sin un proyecto propio:

```
cd ejemplos/proyecto-prueba
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

## Reproducir las fases 1 a 5

```
python scripts/descargar_fuentes.py    # clona OWASP Benchmark Java y Python en data/raw
python scripts/construir_dataset.py    # fase Sample: genera data/dataset_vulnerabilidades.csv
python scripts/preprocesar.py          # fase Modify: genera data/processed y models/preprocesador.joblib
python scripts/auditar_sesgo.py        # comprueba que el dataset no tenga atajos que revelen la etiqueta
python scripts/entrenar.py             # fase Model: compara algoritmos y genera models/modelo.joblib
python scripts/prueba_funcional.py     # fase Assess: analiza ejemplos/proyecto-prueba y lo compara con lo sembrado
```

Las plantillas de los casos controlados están en `scripts/casos_controlados.py` y en los módulos `scripts/plantillas_microservicios.py` (Spring Boot y FastAPI), `scripts/plantillas_node.py` (NestJS y Express) y `scripts/plantillas_openapi.py`.

Los notebooks se ejecutan desde la carpeta `notebooks/` y leen los archivos generados por estos scripts. Para volver a ejecutarlos todos:

```
cd notebooks
python -m jupyter nbconvert --to notebook --execute --inplace 01_sample.ipynb 02_explore.ipynb 03_modify.ipynb 04_model.ipynb 05_assess.ipynb
```

El notebook `06_tarea1_lime.ipynb` (Tarea 1) se ejecutó con el dataset y el modelo de la primera versión, del commit `90e401f`. Sus resultados guardados no cambian, pero para volver a ejecutarlo hay que usar ese commit (`git checkout 90e401f`), porque el modelo actual es otro.

Todos los procesos aleatorios usan la semilla 42, así que el resultado es idéntico en cada ejecución.

## Modelo

El modelo tiene dos etapas aprendidas de los datos:

Cada fragmento se representa con TF-IDF del código (5000 términos), 63 indicadores de seguridad (multiplicados por 4 para que pesen frente a TF-IDF) y el tipo de archivo. El modelo tiene dos etapas aprendidas de los datos:

1. **Detección**: SVM lineal calibrada (`C = 10`) que estima la probabilidad de que el fragmento sea vulnerable. Umbral: 0.55.
2. **Tipificación**: SVM lineal calibrada (`C = 1`) que identifica el CWE del fragmento.

Las categorías OWASP Top 10:2025 y API Security Top 10:2023 se derivan del CWE con `data/mapeo_cwe_owasp.csv`. Si la confianza en el CWE es menor que 0.55, el hallazgo queda como *pendiente de revisión*. Resultados sobre la partición de prueba (385 registros):

| Métrica | Valor |
|---|---|
| Detección: F1 / precisión / recall | 0.846 / 0.842 / 0.851 |
| Detección: AUC-ROC | 0.929 |
| Tipificación CWE: exactitud / F1 macro | 0.901 / 0.839 |
| OWASP multietiqueta: F1 micro / macro (estricto) | 0.737 / 0.591 |
| Exactitud de detección en Benchmark / en casos de estilo microservicio | 0.86 / 0.83 |

Prueba funcional sobre `ejemplos/proyecto-prueba` (4 microservicios, 23 vulnerabilidades sembradas): 18 detectadas, 10 falsos positivos (9 de ellos marcados como pendientes de revisión) y categorías detectadas en 8 de 10 de OWASP Top 10:2025 y 7 de API Security Top 10:2023.

Uso desde Python:

```python
from vulnminer.modelo import ModeloVulnMiner
modelo = ModeloVulnMiner.cargar()
modelo.predecir([codigo], "java")
# tipos: java, python, typescript, javascript, yml, properties, dockerfile, compose, openapi, pom, requirements, package
```
