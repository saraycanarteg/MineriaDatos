# VulnMiner

## 1. ¿Qué es?

Es una herramienta de **minería de datos** que revisa el código de un proyecto de **microservicios** y clasifica posibles vulnerabilidades según:

- **OWASP Top 10:2025**
- **OWASP API Security Top 10:2023**

Se ejecuta desde la consola con una sola instrucción, señala **en qué microservicio, archivo y línea** está cada hallazgo y genera reportes en **JSON y HTML**. No usa LLM ni es una lista de reglas: el componente central es un **modelo de aprendizaje supervisado entrenado y evaluado por nosotros** con la metodología SEMMA.

## 2. Tecnologías

| Para qué | Qué usamos |
|---|---|
| Lenguaje | Python 3.12 |
| Modelos, TF-IDF, calibración, validación cruzada | scikit-learn 1.9 |
| Manejo de datos y matrices dispersas | pandas, numpy, scipy |
| Sobremuestreo | imbalanced-learn |
| Guardar el modelo entrenado | joblib (`models/modelo.joblib`) |
| Notebooks SEMMA y gráficos | Jupyter, nbconvert, matplotlib |
| Explicabilidad (Tarea 1) | LIME |
| Herramienta de consola | `argparse`, instalada como comando `vulnminer` con `pyproject.toml` |
| Reportes | JSON y HTML (con filtros en JavaScript) |
| Fuentes de datos | OWASP Benchmark Java 1.2, OWASP Benchmark Python 0.1 y casos controlados propios |

## 3. Metodología: SEMMA

| Fase | Qué hicimos | Dónde está |
|---|---|---|
| **Sample** | Dataset de **2383 fragmentos** (1197 vulnerables y 1186 seguros) de tres fuentes: OWASP Benchmark Java (535), OWASP Benchmark Python (541) y **1307 casos controlados** generados con 313 plantillas en Spring Boot, FastAPI, NestJS, Express, OpenAPI, Docker y archivos de configuración. Cada plantilla vulnerable tiene su **versión corregida con la misma forma**. Cada fragmento tiene lenguaje, fuente, CWE y categorías OWASP. Tabla de correspondencias de **36 CWE** a OWASP. Partición **68/15/16** (1630 / 368 / 385), separada por plantilla completa, sin duplicados entre conjuntos. | `data/dataset_vulnerabilidades.csv`, `data/mapeo_cwe_owasp.csv`, `docs/fase1_sample.md`, `notebooks/01_sample.ipynb` |
| **Explore** | Distribución de clases (equilibradas), de categorías (desbalanceadas: A05 con 314 y A03 con 20), de lenguajes y longitudes; patrones frecuentes. Encontramos **fugas de etiqueta** en Benchmark (el nombre de la vulnerabilidad en la ruta, textos de relleno) y que la longitud delata la clase. | `notebooks/02_explore.ipynb`, `reports/figures/01–06` |
| **Modify** | Limpieza de comentarios y fugas, tokenización propia de código y **5075 características**: TF-IDF (5000), **63 indicadores de seguridad** (multiplicados por 4) y tipo de archivo (12). Sobremuestreo del desbalance. Auditoría de sesgo. | `vulnminer/features.py`, `scripts/preprocesar.py`, `scripts/auditar_sesgo.py`, `notebooks/03_modify.ipynb` |
| **Model** | Comparamos **regresión logística, SVM lineal y Random Forest** con búsqueda de hiperparámetros y validación cruzada agrupada por plantilla. Elegimos umbrales y la estrategia de etiquetado OWASP. | `scripts/entrenar.py`, `vulnminer/modelo.py`, `notebooks/04_model.ipynb` |
| **Assess** | Precisión, recall, F1, AUC, F1 macro, métricas por categoría OWASP, matrices de confusión, análisis de falsos positivos y negativos, sobreajuste, curva de aprendizaje y **prueba funcional de la CLI** sobre un proyecto no visto. | `notebooks/05_assess.ipynb`, `reports/evaluacion/`, `reports/prueba_funcional/` |

## 4. Técnicas: qué, para qué y cómo

| Técnica | Para qué | Cómo la usamos |
|---|---|---|
| **Limpieza de código** | Que el modelo no aprenda "trampas" | Quitamos comentarios, nombres de categoría en rutas e identificadores y textos de relleno de Benchmark (se reemplazan por `"CONST"`) |
| **Tokenización de código** | Que el modelo entienda identificadores | `executeQuery` se parte en `execute` y `query`; los números se reemplazan por `NUM`; las versiones se conservan (`VER_2_14_1`); se mantienen símbolos clave como `+` y `${` |
| **TF-IDF** (unigramas y bigramas) | Saber qué palabras del código son importantes en cada fragmento | 5000 términos, ajustado solo con el conjunto de entrenamiento |
| **Indicadores de seguridad** (análisis estático) | Darle al modelo señales de seguridad claras | 63 conteos de patrones: SQL concatenado o parametrizado, `exec`, MD5/SHA1, JWT sin verificar, secretos en el código, CORS abierto, contenedor privilegiado, OpenAPI sin `security`... **No asignan categorías**: el modelo aprende cuánto pesa cada uno. Se multiplican por 4 para que no queden opacados por TF-IDF (peso elegido con validación cruzada) |
| **One-hot del tipo de archivo** | Que el modelo sepa si mira Java, un Dockerfile o un OpenAPI | 12 tipos |
| **Sobremuestreo aleatorio** | Compensar las categorías con pocos ejemplos | Se repiten ejemplos de los grupos pequeños del entrenamiento. No usamos SMOTE porque inventaría vectores de código imposibles |
| **Validación cruzada agrupada** (`StratifiedGroupKFold`, 5 pliegues) | Elegir hiperparámetros sin hacer trampa | Las variantes de una misma plantilla siempre quedan en el mismo pliegue |
| **Calibración sigmoide** | Que la SVM dé probabilidades | Esas probabilidades son la **confianza** de cada hallazgo |
| **Umbrales** | Decidir cuándo reportar y cuándo asignar categoría | 0.55 para detección (mayor F1 en validación) y 0.55 para categoría (97 % de categorías correctas en validación) |
| **Tabla CWE → OWASP** | Clasificar en ambos estándares a la vez | El CWE predicho se traduce a OWASP 2025 y API 2023; un hallazgo puede tener una etiqueta de cada uno |
| **Coeficientes del modelo lineal** | Señalar la línea de evidencia | Se elige la línea del fragmento que más suma a la predicción de "vulnerable" |

## 5. El modelo (dos etapas)

1. **Detección**: una **SVM lineal calibrada** (C = 10, con sobremuestreo) estima la probabilidad de que el fragmento sea vulnerable. Si pasa de **0.55**, se reporta.
2. **Tipificación**: otra **SVM lineal calibrada** (C = 1) identifica el **CWE** del fragmento (por ejemplo, CWE-89, inyección SQL).
3. El CWE se traduce a **OWASP 2025 / API 2023** con la tabla de correspondencias. Si la confianza en el CWE es menor que **0.55**, el hallazgo queda como **"pendiente de revisión"** y solo se sugiere el CWE, sin inventar una categoría.

### Comparación y selección (partición de validación)

| Etapa | Algoritmo | Resultado | Elegido |
|---|---|---|---|
| Detección | Regresión logística (C = 100) | AUC 0.900, F1 0.810 | |
| Detección | **SVM lineal (C = 10)** | **AUC 0.903**, F1 0.809 | ✔ |
| Detección | Random Forest | AUC 0.686, F1 0.668 | |
| Tipificación | Regresión logística (C = 100) | F1 macro 0.759 | |
| Tipificación | **SVM lineal (C = 1)** | **F1 macro 0.821** | ✔ |
| Tipificación | Random Forest | F1 macro 0.817 | |

**Por qué la SVM**: tuvo el mejor resultado en validación en las dos etapas, y como es lineal, sus coeficientes permiten explicar la predicción y señalar **la línea que más pesa**. Random Forest rinde mal en la detección porque nuestros datos tienen miles de columnas casi vacías.

### Cómo se entrenó

1. Se construye el dataset (`scripts/construir_dataset.py`).
2. Se limpia el código y se ajusta el preprocesador solo con entrenamiento (`scripts/preprocesar.py`).
3. Se comparan los pesos de los indicadores (1, 2, 4 y 8) y los tres algoritmos con validación cruzada agrupada (`scripts/entrenar.py`).
4. Se eligen el modelo y los umbrales con la partición de validación.
5. El modelo final se reentrena con entrenamiento + validación y se guarda en `models/modelo.joblib` junto con el preprocesador, la tabla CWE–OWASP y los umbrales.
6. La partición de prueba solo se usa al final, en la fase Assess.

Todo usa la semilla 42, así que el proceso se puede reproducir.

### Resultados en la partición de prueba (385 fragmentos no vistos)

| Métrica | Valor |
|---|---|
| Detección: F1 / precisión / recall | **0.846** / 0.842 / 0.851 |
| Detección: AUC-ROC | **0.929** |
| Tipificación CWE: exactitud / F1 macro | **0.901** / 0.839 |
| OWASP multietiqueta: F1 micro / F1 macro | 0.737 / 0.591 |
| Exactitud de detección: Benchmark / casos de estilo microservicio | 0.86 / **0.83** |
| CWE correcto en hallazgos "Requiere verificación" | **97.5 %** |

Sin sobreajuste en la selección: validación cruzada 0.75, validación 0.82 y prueba 0.85 son coherentes.

## 6. La herramienta (demo)

### Instalación (una vez)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .          # crea el comando vulnminer
vulnminer info            # comprueba que el modelo carga
```

### Ejecución sobre cualquier proyecto

```powershell
C:\Users\sncan\Documents\MineriaDatos\.venv\Scripts\activate   # en cada terminal nueva
cd <raiz-del-proyecto>
vulnminer scan . --standards owasp2025,api2023 --format json,html --output .\reportes
start .\reportes\analisis.html
```

| Opción | Para qué |
|---|---|
| `--max-console 0` | Ver todos los hallazgos en consola (por defecto, 20) |
| `--threshold 0.6` | Ser más estricto si salen demasiados hallazgos |
| `--include-tests` | Analizar también el código de pruebas |
| `--standards owasp2025` | Usar un solo estándar |

### Flujo interno

1. **Descubre los microservicios** por sus archivos de proyecto (`pom.xml`, `build.gradle`, `package.json`, `requirements.txt`, `pyproject.toml`, `Dockerfile`...) y reconoce su tecnología (`vulnminer/descubrimiento.py`).
2. **Divide** cada archivo en métodos o funciones; la configuración se analiza completa (`vulnminer/fragmentos.py`).
3. **Clasifica** cada fragmento con el modelo ya entrenado, sin reentrenar (`vulnminer/modelo.py`).
4. **Ubica la línea** de evidencia con los coeficientes del modelo (`vulnminer/analisis.py`).
5. **Describe** el hallazgo: severidad justificada y recomendación según el CWE (`vulnminer/conocimiento.py`). Esta parte no decide si hay vulnerabilidad; eso lo hace el modelo.
6. **Reporta** en consola, JSON y HTML (`vulnminer/reportes.py`).

### Qué soporta

| Tipo | Detalle |
|---|---|
| **Lenguajes** | Java, Python, TypeScript (`.ts`, `.tsx`) y JavaScript (`.js`, `.mjs`, `.cjs`, `.jsx`) |
| **Frameworks que reconoce** | Spring Boot (Maven), FastAPI, Flask, NestJS y Express |
| **Configuración** | `application.yml`/`.yaml`/`.properties` (y variantes como `application-dev`), `Dockerfile` (y `Dockerfile.prod`), `docker-compose.yml`/`compose.yaml` |
| **Definiciones de API** | OpenAPI/Swagger en YAML o JSON, reconocidas por nombre o por contenido |
| **Dependencias** | `pom.xml`, `requirements.txt`, `package.json` |
| **No soportados** | Kotlin, Go, C#, Ruby y PHP: se listan, pero no se clasifican |

### Cada hallazgo incluye

Identificador, microservicio, archivo, línea, descripción, evidencia (línea y contexto), categoría OWASP 2025, categoría API 2023, CWE, **confianza** del modelo, **severidad con su justificación**, recomendación y estado. La confianza y la severidad son **independientes**: la confianza dice qué tan seguro está el modelo; la severidad, qué tan grave sería el problema.

**Estados**:
- **Requiere verificación**: el modelo está seguro del tipo de problema.
- **Pendiente de revisión**: el modelo ve un problema pero no está seguro del tipo; aquí se concentran los falsos positivos.

El reporte HTML se puede **filtrar** por servicio, categoría, severidad y estado, y muestra las 20 categorías OWASP indicando cuáles **no se evalúan** (API6, API9 y API10) y por qué.

> Los hallazgos son **potenciales**, no vulnerabilidades confirmadas: requieren revisión manual.

## 7. Limitaciones (decirlas con honestidad)

- **Datos de plantillas**: el 55 % del dataset son casos controlados nuestros; el modelo reconoce bien esas formas de escribir cada vulnerabilidad, no toda la variedad del código real.
- **Bolsa de palabras**: el modelo no sigue el flujo de datos; un control presente puede "tapar" una debilidad sin relación con él.
- **Lo que falta no se ve**: BOLA, BFLA y asignación masiva dependen de un control *ausente*; por eso se marcan para revisión manual.
- **Dependencias**: no puede saber qué versión de una librería tiene un CVE (A03 casi sin aciertos). Mejora propuesta: consultar OSV o NVD.
- **Configuración**: un archivo de configuración se analiza completo y da un solo hallazgo, aunque tenga varios problemas.
- **No evaluadas**: API6, API9 y API10 dependen de la lógica de negocio o del despliegue.

## 8. Conclusión

La minería de datos **sirve como primer filtro** para priorizar la revisión de seguridad en microservicios: detecta bien (F1 0.85, AUC 0.93), clasifica el CWE en el 90 % de los casos, cubre más categorías de las exigidas, es explicable y ubica cada hallazgo en el código. **No reemplaza** la revisión manual: funciona mejor cuando la vulnerabilidad está escrita explícitamente en el código y peor cuando depende de lo que falta o de la lógica de negocio. La mayor mejora vino de **ampliar la variedad de los datos**, no de cambiar de algoritmo.
