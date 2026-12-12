# Informe técnico: VulnMiner

**Minería de datos aplicada a la clasificación de vulnerabilidades en arquitecturas de microservicios**

Universidad de las Fuerzas Armadas ESPE · Departamento de Ciencias de la Computación · Carrera de Ingeniería en Software

Desarrollo de Software Seguro · Laboratorio 1

**Integrantes:** Ayuquina Danny, Cañarte Saray, Villagómez Freire Doménica Nicole

**Docente:** Ing. Geovanny Cudco

1 de diciembre de 2026

## Introducción

Este informe corresponde al Laboratorio 1 de Desarrollo de Software Seguro. Presenta VulnMiner, una herramienta de línea de comandos que analiza un repositorio de microservicios y reporta posibles vulnerabilidades clasificadas según OWASP Top 10:2025 y OWASP API Security Top 10:2023. Su componente central es un modelo de clasificación supervisada construido con la metodología SEMMA a partir de 2383 fragmentos de código y configuración etiquetados.

| Elemento | Descripción |
|---|---|
| Proyecto | VulnMiner: clasificación de vulnerabilidades en microservicios con minería de datos |
| Asignatura | Desarrollo de Software Seguro |
| Metodología | SEMMA (Sample, Explore, Modify, Model, Assess) |
| Estándares | OWASP Top 10:2025 y OWASP API Security Top 10:2023 |
| Modelo | Dos SVM lineales calibradas: detección (vulnerable o no) y tipificación (CWE) |
| Lenguajes analizados | Java, Python, TypeScript y JavaScript, más archivos de configuración, Docker, OpenAPI y dependencias |
| Repositorio | https://github.com/saraycanarteg/MineriaDatos |

En la partición de prueba (385 registros no usados en ninguna decisión) la detección alcanza F1 0.846 y AUC-ROC 0.929, y la tipificación acierta el CWE en el 90 % de los fragmentos. Sobre un proyecto de cuatro microservicios escrito aparte, con 23 vulnerabilidades sembradas, la herramienta detecta 18, cubre 8 categorías de Top 10:2025 y 7 de API Security Top 10:2023, y 10 de sus 11 hallazgos con categoría son vulnerabilidades reales. Los hallazgos sin evidencia suficiente para asignar categoría se marcan como *pendientes de revisión*, y ahí se concentran 9 de los 10 falsos positivos.

## 1. Problema y objetivos

Las arquitecturas de microservicios reparten la lógica de una aplicación entre servicios escritos en lenguajes y frameworks distintos, cada uno con su código, su configuración, sus dependencias y su definición de API. Revisar la seguridad de un proyecto así a mano es lento, y las herramientas de análisis estático basadas en reglas cubren bien algunos patrones pero necesitan una regla por cada forma de escribir cada vulnerabilidad.

El laboratorio plantea otra aproximación: aprender de ejemplos etiquetados qué distingue el código vulnerable del seguro y usar ese modelo para clasificar los fragmentos de un proyecto nuevo. La pregunta orientadora es:

> ¿En qué medida un modelo de minería de datos desarrollado mediante la metodología SEMMA permite identificar y clasificar posibles vulnerabilidades de seguridad en proyectos basados en arquitecturas de microservicios, conforme a OWASP Top 10:2025 y OWASP API Security Top 10:2023?

**Objetivo general.** Desarrollar e integrar un modelo de minería de datos que identifique patrones asociados con posibles vulnerabilidades en proyectos de microservicios y los clasifique según OWASP Top 10:2025 y OWASP API Security Top 10:2023, mediante una herramienta de línea de comandos y siguiendo la metodología SEMMA.

**Objetivos específicos.**

1. Construir un dataset etiquetado con ejemplos de código y configuración seguros y vulnerables, asociados con categorías OWASP.
2. Aplicar las fases de SEMMA para explorar, preparar y transformar los datos.
3. Implementar y comparar al menos dos algoritmos de clasificación supervisada.
4. Integrar el modelo seleccionado en una herramienta CLI que analice proyectos de microservicios.
5. Clasificar los hallazgos según ambos estándares y generar reportes con evidencias y recomendaciones.
6. Evaluar el modelo y la herramienta con métricas de clasificación y con proyectos no usados en el entrenamiento.

Las restricciones del enunciado condicionan el diseño: el componente central debe ser un modelo entrenado y evaluado (no se aceptan soluciones que solo ejecuten analizadores existentes o reglas manuales, ni LLM), la herramienta debe analizar el proyecto sin reentrenar y cada hallazgo debe llevar ubicación, evidencia, categorías de ambos estándares, CWE, confianza, severidad justificada, recomendación y estado de verificación.

## 2. Tecnologías y alcance

| Para qué | Tecnología |
|---|---|
| Lenguaje | Python 3.12 |
| Modelos, TF-IDF, calibración y validación cruzada | scikit-learn 1.9 |
| Manejo de datos y matrices dispersas | pandas, numpy y scipy |
| Sobremuestreo | imbalanced-learn |
| Serialización del modelo | joblib (`models/modelo.joblib`) |
| Notebooks SEMMA y gráficos | Jupyter, nbconvert y matplotlib |
| Explicabilidad (Tarea 1) | LIME |
| Herramienta de consola | `argparse`, instalada como comando `vulnminer` con `pyproject.toml` |
| Reportes | JSON y HTML con filtros en JavaScript |
| Control de versiones | Git y GitHub |

La herramienta analiza los siguientes tipos de archivo:

| Tipo | Detalle |
|---|---|
| Código fuente | Java, Python, TypeScript (`.ts`, `.tsx`) y JavaScript (`.js`, `.mjs`, `.cjs`, `.jsx`) |
| Frameworks reconocidos | Spring Boot (Maven), FastAPI, Flask, NestJS y Express |
| Configuración | `application.yml`, `.yaml` y `.properties` (con variantes como `application-dev`), `Dockerfile` (y variantes como `Dockerfile.prod`), `docker-compose.yml` y `compose.yaml` |
| Definiciones de API | OpenAPI y Swagger en YAML o JSON, reconocidas por nombre o por contenido |
| Dependencias | `pom.xml`, `requirements.txt` y `package.json` |
| No soportados | Kotlin, Go, C#, Ruby y PHP se listan en el reporte, pero no se clasifican |

## 3. Metodología SEMMA

Cada fase de SEMMA tiene un notebook en `notebooks/` y su procesamiento vive en scripts y en el paquete `vulnminer/`, de modo que la herramienta reutiliza exactamente el mismo código que el entrenamiento. Todos los procesos aleatorios usan la semilla 42.

### 3.1 Sample

**Fuentes.** Se combinaron tres fuentes, descritas en `docs/fase1_sample.md`:

| Fuente | Registros | Aporte |
|---|---|---|
| OWASP Benchmark Java 1.2 | 535 | Inyecciones (SQL, comandos, LDAP, XPath), XSS, path traversal, criptografía y hash débiles, aleatoriedad, cookies y límites de confianza. Muchos casos seguros contienen la llamada peligrosa, pero el dato nunca llega a ella |
| OWASP Benchmark Python 0.1 | 541 | Lo anterior en Flask, más inyección de código, deserialización, redirecciones abiertas y XXE |
| Casos controlados del equipo | 1307 | Riesgos de API (BOLA, BFLA, SSRF, asignación masiva, consumo de recursos), autenticación, excepciones, registro, configuración y dependencias, y las debilidades de Benchmark con estilo de microservicio |

Los casos controlados se generan con 313 plantillas en Spring Boot, FastAPI, NestJS (TypeScript), Express (JavaScript), `application.yml`/`.properties`, `Dockerfile`, `docker-compose.yml`, OpenAPI (YAML y JSON), `pom.xml`, `requirements.txt` y `package.json`. Cada plantilla vulnerable tiene una versión corregida con la misma forma (mismo framework, mismo endpoint) en la que solo cambia el control de seguridad, y se instancia cinco veces variando entidades, rutas y nombres de servicio de forma balanceada entre las clases.

**Muestreo.** Benchmark está muy desbalanceado por categoría (504 casos de inyección SQL frente a 35 de XPath en Java), así que se aplicó un muestreo estratificado con un tope de 25 casos por pareja (categoría, etiqueta). Después se eliminaron 270 duplicados exactos. El dataset final tiene **2383 registros, 1197 vulnerables y 1186 seguros**, en cuatro lenguajes y ocho formatos de configuración.

**Etiquetas.** Cada registro tiene un CWE y, si es vulnerable, sus categorías OWASP derivadas de `data/mapeo_cwe_owasp.csv` (36 CWE). La correspondencia con Top 10:2025 sigue la lista oficial de OWASP; la de API Security 2023, que no publica una tabla completa, combina los CWE citados en cada riesgo con el criterio del equipo, marcado como tal en la tabla. El dataset cubre las 10 categorías de Top 10:2025 y 7 de API Security 2023. **API6, API9 y API10 se declaran no evaluadas**: dependen de la lógica de negocio, del inventario de despliegue o de la confianza en APIs de terceros, y nada de eso se observa en un archivo aislado.

**Partición.** El enunciado recomienda 70/15/15; se obtuvo 68/15/16 (1630, 368 y 385 registros). Benchmark se parte de forma estratificada; los casos controlados se reparten por **plantillas completas**, para que las variantes casi idénticas de un mismo ejemplo no queden a la vez en entrenamiento y prueba. Se comprobó que ningún código idéntico ni ninguna plantilla aparece en más de una partición.

![Figura 1: Ejemplos vulnerables por categoría de OWASP Top 10:2025 y API Security Top 10:2023.](../reports/figures/01_distribucion_owasp.png)

### 3.2 Explore

El análisis exploratorio (`notebooks/02_explore.ipynb`) encontró que las clases binarias están equilibradas en las tres fuentes, pero las categorías no: A05 tiene 314 ejemplos y A03 solo 20. Java (940) y Python (867) concentran la mayoría de los registros, seguidos de TypeScript (208), OpenAPI (120) y JavaScript (118). También encontró tres problemas que condicionaron las fases siguientes:

- **Fugas de etiqueta.** Benchmark incluye el nombre de la categoría en las rutas (`/sqli-00/`), una cabecera de licencia común y literales de relleno (`bobs_your_uncle`, `This_should_always_happen`) asociados a una clase.
- **La longitud delata la fuente y, en parte, la clase**, porque las correcciones añaden código. Por eso no es una característica del modelo.
- **Ningún patrón por sí solo separa las clases**, sobre todo en Benchmark, donde muchos pares solo difieren en el flujo de datos.

![Figura 2: Ejemplos vulnerables y no vulnerables por fuente.](../reports/figures/02_vulnerable_vs_no_vulnerable.png)

![Figura 3: Registros por tipo de archivo y lenguaje.](../reports/figures/03_distribucion_lenguaje.png)

![Figura 4: Indicadores de seguridad con mayor diferencia de frecuencia entre clases.](../reports/figures/05_frecuencia_patrones.png)

### 3.3 Modify

El pipeline (`vulnminer/features.py`, `scripts/preprocesar.py`) es un `ColumnTransformer` ajustado solo con el conjunto de entrenamiento:

1. **Limpieza**: elimina comentarios respetando las cadenas, los nombres de categoría, los identificadores de Benchmark y los literales de relleno (sustituidos por `"CONST"`).
2. **Tokenización propia de código**: identificadores completos y partidos en subpalabras (`executeQuery` → `execute`, `query`), números como `NUM`, versiones conservadas (`VER_2_14_1`) y símbolos relevantes (`+`, `${`).
3. **Tres bloques de características** (5075 columnas):
   - TF-IDF de unigramas y bigramas (5000 términos).
   - **63 indicadores de seguridad**: conteos de patrones agrupados según las características que sugiere el enunciado (consultas dinámicas y parametrizadas, criptografía, autenticación y autorización, tokens y credenciales, validación de entradas, archivos y rutas, endpoints REST, excepciones, registro, configuración y contenedores, dependencias y definiciones OpenAPI). Se escalan con `MaxAbsScaler` y se **multiplican por 4** para que pesen frente a los 5000 términos de TF-IDF.
   - Tipo de archivo en one-hot (12 tipos).
4. **Desbalance**: sobremuestreo aleatorio de los estratos más pequeños del entrenamiento. No se usó SMOTE, porque interpolaría vectores de código imposibles.

Los indicadores son **características de entrada**: no asignan categorías ni deciden nada por sí solos; el modelo aprende cuánto pesa cada uno. Es la forma en que el enunciado admite el análisis estático, como componente complementario.

Una **auditoría de sesgo** (`scripts/auditar_sesgo.py`) comprobó que los metadatos no revelan la etiqueta, que las entidades de las plantillas son independientes de la clase y que las características que más usa un clasificador lineal son indicadores con sentido de seguridad.

### 3.4 Model

**Diseño en dos etapas** (`vulnminer/modelo.py`):

1. **Detección**: clasificador binario que estima la probabilidad de que el fragmento sea vulnerable.
2. **Tipificación**: clasificador multiclase del CWE, entrenado con vulnerables y seguros (un fragmento seguro está etiquetado con la debilidad que evita, lo que duplica los datos por CWE).
3. **Etiquetado OWASP**: el CWE predicho se traduce a las categorías de ambos estándares con la tabla de correspondencias. Si la confianza del CWE está por debajo del umbral de categoría, el hallazgo queda como *pendiente de revisión* y el CWE solo se sugiere.

**Algoritmos comparados.** Se compararon tres algoritmos:

- **Regresión logística**: asigna un peso a cada característica, suma las contribuciones y convierte el resultado en una probabilidad.
- **SVM lineal**: busca el hiperplano que separa las dos clases con el mayor margen posible.
- **Random Forest**: combina el voto de muchos árboles de decisión entrenados con subconjuntos de datos y características.

La búsqueda de hiperparámetros usó validación cruzada estratificada y **agrupada por plantilla** (`StratifiedGroupKFold`, 5 pliegues), con pesos de clase balanceados, y la comparación final se hizo en la partición de validación. El hiperparámetro `C` de la regresión logística y de la SVM regula cuánto se penaliza equivocarse en el entrenamiento: un `C` alto ajusta más la frontera a los datos y uno bajo la simplifica.

| Algoritmo | Hiperparámetros explorados |
|---|---|
| Regresión logística | `C` ∈ {0.1, 1, 10, 100} |
| SVM lineal | `C` ∈ {0.01, 0.1, 1, 10} |
| Random Forest (300 árboles) | `max_features` ∈ {sqrt, 0.05}, `min_samples_leaf` ∈ {1, 3} |

El modelo final se reentrena con entrenamiento y validación (1998 registros) y se serializa en `models/modelo.joblib` junto con el preprocesador, la tabla CWE–OWASP y los umbrales. El procedimiento completo está en `scripts/entrenar.py`.

### 3.5 Assess

La evaluación (`notebooks/05_assess.ipynb`) usa el modelo serializado, el mismo que carga la CLI, sobre la partición de prueba: métricas de detección y tipificación, métricas multietiqueta (F1 micro y macro, Hamming, coincidencia exacta) en lectura estricta y con sugerencias, desempeño por categoría, por fuente y por tipo de archivo, análisis de falsos positivos y negativos con la contribución de cada característica, sobreajuste, curva de aprendizaje y utilidad del estado *pendiente de revisión*. La sección 8 del notebook añade la **prueba funcional de la CLI** sobre un proyecto completo no visto.

## 4. Arquitectura de la solución

```
          ENTRENAMIENTO (una vez)                         ANÁLISIS (cada ejecución, sin reentrenar)

 OWASP Benchmark ─┐                                     proyecto-microservicios/
 Casos controlados ┼─► dataset_vulnerabilidades.csv       │
 (313 plantillas) ─┘          │                           ▼
                              ▼                     descubrimiento.py  microservicios, tecnologías, archivos
                  features.py (limpieza,                  │
                  tokenización, TF-IDF,                   ▼
                  indicadores ×4, tipo)             fragmentos.py      métodos y funciones con su ubicación
                              │                           │
                              ▼                           ▼
                  entrenar.py (selección,  ──────►  modelo.joblib      preprocesador + detección + tipificación
                  umbrales, reentrenamiento)              │            + tabla CWE-OWASP + umbrales
                                                          ▼
                                                    analisis.py        categorías OWASP, línea de evidencia
                                                          │
                                                          ▼
                                                    conocimiento.py    descripción, severidad, recomendación
                                                          │
                                                          ▼
                                                    reportes.py        consola, analisis.json, analisis.html
```

**Componentes de la herramienta** (`vulnminer/`):

| Módulo | Función |
|---|---|
| `descubrimiento.py` | Identifica cada microservicio por sus archivos de proyecto (`pom.xml`, `build.gradle`, `package.json`, `requirements.txt`, `pyproject.toml`, `Dockerfile`...), reconoce Spring Boot, FastAPI, Flask, NestJS, Express y Docker, y clasifica los archivos por tipo. Las definiciones OpenAPI se reconocen por nombre o por contenido |
| `fragmentos.py` | Divide cada archivo con la misma granularidad que el entrenamiento: métodos de Java (con la cabecera de la clase como contexto), funciones de Python y métodos o manejadores de TypeScript y JavaScript; la configuración se analiza completa |
| `modelo.py` | Carga el modelo y predice la probabilidad de vulnerable, el CWE, la confianza, el CWE alternativo, las categorías y el estado |
| `analisis.py` | Orquesta el análisis y localiza la **línea de evidencia**: transforma cada línea del fragmento y elige la que más contribuye a la predicción según los coeficientes del propio modelo |
| `conocimiento.py` | Base de conocimiento por CWE: descripción, severidad base ajustada al contexto (por ejemplo, si está expuesto en un endpoint), justificación y recomendación de remediación. No decide si hay vulnerabilidad |
| `reportes.py` | Resumen en consola con el formato del enunciado, JSON y HTML filtrable por microservicio, categoría, severidad y estado |
| `catalogo.py` | Las 20 categorías de ambos estándares, con las no evaluadas y su motivo |

**Cada hallazgo** incluye los 13 campos que pide el enunciado: identificador, microservicio, archivo, línea, descripción, evidencia (línea señalada, contexto, indicadores activados y términos que más pesaron), categoría OWASP Top 10:2025, categoría API Security 2023 cuando corresponde, CWE, confianza del modelo, severidad con su justificación, recomendación y estado.

**La confianza y la severidad son independientes**: la confianza dice qué tan seguro está el modelo de que el patrón existe; la severidad, qué tan grave sería. Los estados distinguen hallazgos potenciales de vulnerabilidades confirmadas:

- *Requiere verificación*: categoría asignada con confianza suficiente.
- *Pendiente de revisión*: el modelo ve un problema, pero no está seguro del tipo.

Además, las debilidades que dependen de la lógica de negocio o del contexto de ejecución (autorización por objeto y por función, asignación masiva, consumo de recursos, límites de confianza, intentos de autenticación y registro de eventos) se marcan como de revisión manual, como pide el enunciado.

## 5. Experimentos

Todas las decisiones se tomaron con validación cruzada agrupada sobre entrenamiento o con la partición de validación; la de prueba solo se usó en la fase Assess.

### 5.1 Peso de los indicadores

Con los indicadores sin ponderar, los 5000 términos de TF-IDF dominaban y el modelo aprendía vocabulario de los frameworks. Las explicaciones LIME de la Tarea 1 lo mostraron, y la ponderación se eligió con validación cruzada (F1 de detección, regresión logística):

| Peso | 1 | 2 | 4 | 8 |
|---|---|---|---|---|
| F1 en validación cruzada (mejor `C`) | 0.741 | 0.755 | **0.768** | 0.759 |

### 5.2 Comparación de algoritmos

| Etapa | Algoritmo | F1 validación cruzada | Validación | Elegido |
|---|---|---|---|---|
| Detección | Regresión logística (`C = 100`) | 0.768 | F1 0.810, AUC 0.900 | |
| Detección | **SVM lineal (`C = 10`)** | 0.748 | F1 0.809, AUC **0.903** | ✔ |
| Detección | Random Forest | 0.630 | F1 0.668, AUC 0.686 | |
| Tipificación | Regresión logística (`C = 100`) | 0.769 | F1 macro 0.759 | |
| Tipificación | **SVM lineal (`C = 1`)** | 0.802 | F1 macro **0.821** | ✔ |
| Tipificación | Random Forest | 0.847 | F1 macro 0.817 | |

Los criterios se fijaron antes de comparar: AUC-ROC en validación para la detección (el umbral se ajusta después y la probabilidad se reporta como confianza) y F1 macro en validación para la tipificación (todos los CWE pesan igual). En la detección la SVM y la regresión logística están empatadas en la práctica; Random Forest queda muy por debajo con características dispersas de alta dimensión. En la tipificación Random Forest lidera en validación cruzada, pero la SVM lo supera por poco en validación. La SVM se calibra con una sigmoide para producir probabilidades; sigue siendo lineal, así que sus coeficientes se interpretan y sirven para localizar la línea de evidencia.

![Figura 5: Comparación de los tres algoritmos en la partición de validación.](../reports/figures/08_comparacion_algoritmos.png)

![Figura 6: Coeficientes más influyentes de la detección y de la tipificación.](../reports/figures/10_caracteristicas_relevantes.png)

### 5.3 Sobremuestreo, umbrales y etiquetado

- **Sobremuestreo**: mejora la detección (F1 0.809 → 0.818) y no la tipificación (0.821 → 0.818); se usa solo en la detección.
- **Umbral de detección**: se probaron valores de 0.30 a 0.70 y se eligió **0.55**, el de mayor F1 en validación (0.835).
- **Umbral de categoría**: se probaron valores de 0.10 a 0.90 y se eligió **0.55**, el menor con el que al menos el 95 % de las categorías asignadas en validación son correctas (97 %). Deja como pendientes uno de cada cinco hallazgos.
- **Estrategia de etiquetado**: se comparó derivar las etiquetas del CWE (A) con un clasificador por etiqueta OWASP (B). Sin umbral de categoría, A iguala o supera a B (F1 macro 0.63 frente a 0.61); con el umbral, A baja a 0.48 porque los pendientes cuentan como error. Se eligió A porque entrega el CWE, produce combinaciones coherentes con la tabla y permite el estado *pendiente de revisión* con una exactitud conocida.

![Figura 7: Elección del umbral de detección y del umbral de categoría en validación.](../reports/figures/09_umbrales.png)

### 5.4 Ampliación del dataset

La primera versión del modelo (1541 registros, solo Java, Python y configuración) tenía una debilidad clara: en los casos de estilo microservicio la exactitud de detección era 0.74, frente a 0.86 en Benchmark, porque las inyecciones y la criptografía solo aparecían con el estilo de Benchmark y el modelo asociaba el vocabulario de Spring Boot y FastAPI con "vulnerable". La prueba de la CLI sobre un proyecto de ejemplo lo confirmó: marcaba casi cualquier endpoint, incluido `/health`. Para corregirlo se añadieron 218 plantillas (debilidades de Benchmark en Spring Boot y FastAPI, todas las categorías en NestJS y Express, OpenAPI, `package.json` y nuevas variantes de BOLA, BFLA, SSRF y asignación masiva), 17 indicadores nuevos y la ponderación de los indicadores.

| Medida en prueba | 1.ª versión | Versión final |
|---|---|---|
| Registros del dataset / tipos de archivo | 1541 / 8 | 2383 / 12 |
| Detección: F1 / AUC-ROC | 0.815 / 0.913 | **0.846 / 0.929** |
| Exactitud de detección en casos de estilo microservicio | 0.74 | **0.83** |
| Tipificación: exactitud / F1 macro | 0.916 / 0.885 | 0.901 / 0.839 |
| OWASP multietiqueta (estricto): F1 micro / macro | 0.648 / 0.476 | **0.737 / 0.591** |
| Categorías con aciertos en prueba: Top 10:2025 / API 2023 | 8 / 3 | 7 / **6** |

Las particiones de prueba de ambas versiones no son idénticas (263 y 385 registros), así que la comparación es orientativa. La tipificación baja algo porque la prueba incluye ahora más lenguajes y formatos, con 30 CWE distintos.

## 6. Resultados

### 6.1 Partición de prueba

| Métrica | Valor |
|---|---|
| Detección: precisión / recall / F1 | 0.842 / 0.851 / 0.846 |
| Detección: AUC-ROC | 0.929 |
| Tipificación CWE: exactitud / F1 macro | 0.901 / 0.839 |
| OWASP multietiqueta, lectura estricta: F1 micro / F1 macro / Hamming / coincidencia exacta | 0.737 / 0.591 / 0.018 / 0.787 |
| Exactitud de detección: Benchmark Java / Benchmark Python / casos controlados | 0.86 / 0.86 / 0.83 |
| CWE correcto en hallazgos *Requiere verificación* / *Pendiente de revisión* | 97.5 % / 47 % |

La matriz de confusión de la detección tiene 160 verdaderos negativos, 165 verdaderos positivos, 31 falsos positivos y 29 falsos negativos.

![Figura 8: Matriz de confusión, curva ROC y curva precisión-recall de la detección en prueba.](../reports/figures/11_evaluacion_deteccion.png)

**Desempeño por categoría** (prueba, lectura estricta):

| Categoría | Soporte | Precisión | Recall | F1 |
|---|---|---|---|---|
| A01:2025 Pérdida de control de acceso | 35 | 0.89 | 0.71 | 0.79 |
| A02:2025 Configuración de seguridad incorrecta | 23 | 0.81 | 0.74 | 0.77 |
| A03:2025 Fallas en la cadena de suministro | 3 | 0.00 | 0.00 | 0.00 |
| A04:2025 Fallas criptográficas | 31 | 0.82 | 0.74 | 0.78 |
| A05:2025 Inyección | 53 | 0.84 | 0.79 | 0.82 |
| A06:2025 Diseño inseguro | 16 | 0.94 | 0.94 | 0.94 |
| A07:2025 Fallas de autenticación | 9 | — | 0.00 | 0.00 |
| A08:2025 Fallas de integridad del software o de los datos | 18 | 0.89 | 0.44 | 0.59 |
| A09:2025 Fallas de registro y alerta | 1 | 0.00 | 0.00 | 0.00 |
| A10:2025 Manejo inadecuado de condiciones excepcionales | 5 | 1.00 | 1.00 | 1.00 |
| API1:2023 Autorización a nivel de objeto | 10 | 1.00 | 0.50 | 0.67 |
| API2:2023 Autenticación incorrecta | 10 | 1.00 | 0.10 | 0.18 |
| API3:2023 Autorización a nivel de propiedades | 10 | — | 0.00 | 0.00 |
| API4:2023 Consumo ilimitado de recursos | 10 | 1.00 | 1.00 | 1.00 |
| API5:2023 Autorización a nivel de función | 9 | 1.00 | 0.56 | 0.71 |
| API7:2023 Falsificación de solicitudes del lado del servidor | 1 | 1.00 | 1.00 | 1.00 |
| API8:2023 Configuración de seguridad incorrecta | 15 | 1.00 | 0.67 | 0.80 |
| API6, API9 y API10 | — | — | — | No evaluadas |

Las mejor clasificadas son A10 y API4 (F1 1.00), A06 (0.94), A05 (0.82), API8 (0.80), A01 (0.79), A04 (0.78) y A02 (0.77). Las más débiles son A07 y API2 (autenticación), A03 (dependencias), A09 (registro) y API3 (asignación masiva), que en prueba dependen de una o dos plantillas. Hay clasificaciones correctas en 7 categorías de Top 10:2025 y 6 de API Security 2023 (se exigen 5 y 4).

![Figura 9: Precisión y recall por categoría OWASP en la partición de prueba.](../reports/figures/13_metricas_por_categoria.png)

![Figura 10: Matriz de confusión de la tipificación CWE en prueba.](../reports/figures/12_confusion_cwe.png)

**Análisis de errores.** Los errores de tipificación se concentran en pares de CWE que comparten vocabulario: la asignación masiva (CWE-915) se confunde con la autorización por objeto (CWE-639) y con el consumo de recursos (CWE-770), porque los tres son controladores REST que leen un identificador y un cuerpo; XXE (CWE-611) se confunde con inyección XPath (CWE-643), porque ambos procesan XML; y los secretos en configuración (CWE-798) se confunden con la configuración insegura general (CWE-16).

En la detección, los falsos positivos más confiados (hasta 0.71) son versiones seguras en FastAPI: una cookie de sesión con `secure=True`, donde el indicador protector casi se compensa con el que señala el uso de cookies, y la lectura de un carrito desde una cookie con `json.loads`, que se parece a los casos de deserialización insegura aunque no ejecuta código. El falso negativo más confiado es un path traversal de Benchmark Python, en el que el indicador `validacion_entrada` se activa con una función que protege contra XSS pero no contra rutas manipuladas. Le siguen los archivos de dependencias, cuyas probabilidades (0.33–0.67) son prácticamente aleatorias, y algunas plantillas justo debajo del umbral (el secreto JWT en Express y las definiciones OpenAPI en JSON). Los errores se explican por tres causas: formatos y estilos con pocas plantillas, indicadores que no consideran el contexto e información que no está en el código, como los CVE de las dependencias.

**Estabilidad.** Las tres estimaciones sobre datos no vistos son coherentes (detección: validación cruzada 0.75, validación 0.82, prueba 0.85), así que la selección no sobreajustó la partición de validación. El modelo sí memoriza el entrenamiento (F1 0.97), y la curva de aprendizaje empieza a aplanarse: lo que limita al modelo es la variedad de los datos, no su cantidad.

![Figura 11: Curva de aprendizaje de la detección.](../reports/figures/14_curva_aprendizaje.png)

### 6.2 Prueba funcional

Para medir el comportamiento de la herramienta sobre un proyecto completo se escribió, después de fijar el modelo, `ejemplos/proyecto-prueba/`: un `api-gateway` en Express, un `user-service` en NestJS, un `product-service` en Spring Boot, un `order-service` en FastAPI, una definición OpenAPI y un `docker-compose.yml`. Ninguno de sus archivos se usó para entrenar ni para ajustar umbrales, y su código no se copió de las plantillas. Tiene 23 vulnerabilidades sembradas que cubren las 10 categorías de Top 10:2025 y 7 de API Security 2023, junto con código correcto para medir falsos positivos. `scripts/prueba_funcional.py` ejecuta el mismo análisis que `vulnminer scan` y compara el resultado con la lista de referencia.

| Medida | Valor |
|---|---|
| Microservicios / archivos / fragmentos analizados | 4 / 44 / 76 |
| Vulnerabilidades detectadas | **18 de 23** (recall 0.78) |
| Hallazgos / falsos positivos | 28 / 10 (precisión 0.64) |
| En las detectadas: línea exacta / CWE / OWASP 2025 / API 2023 correctos | 12 / 13 / 14 / 13 |
| Hallazgos *Requiere verificación* que son vulnerabilidades reales | **10 de 11** |
| Falsos positivos que quedaron *Pendiente de revisión* | **9 de 10** |
| Categorías detectadas: Top 10:2025 / API 2023 | **8 de 10 / 7 de 7 sembradas** |

Los cinco falsos negativos tienen causas identificadas: dos archivos de dependencias (A03), una inyección de comandos cuyo endpoint comprueba el rol del usuario (el indicador de control de roles "tapa" la inyección), un registro de datos de tarjeta que el indicador de datos sensibles no reconoce y una operación sin autenticación diluida en una definición OpenAPI de 120 líneas. Los falsos positivos son sobre todo endpoints de Spring con parámetros (el sesgo "endpoint con parámetro = vulnerable", reducido pero no eliminado) y archivos de infraestructura con probabilidades justo sobre el umbral. Los reportes generados están en `reports/prueba_funcional/`.

## 7. Instalación y uso

La herramienta requiere Python 3.12 o superior. Se instala una sola vez:

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
vulnminer info
```

`pip install -e .` crea el comando `vulnminer`, y `vulnminer info` muestra el modelo cargado, los umbrales, los tipos de archivo soportados y las categorías evaluadas y no evaluadas. Para analizar un proyecto, con el entorno activado, se ejecuta una única instrucción desde su raíz:

```
cd proyecto-microservicios
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

| Opción | Descripción |
|---|---|
| `ruta` | Raíz del proyecto (por defecto, el directorio actual) |
| `--standards` | `owasp2025`, `api2023` o ambos |
| `--format` | `json`, `html` o ambos |
| `--output` | Carpeta de los reportes (`analisis.json` y `analisis.html`) |
| `--threshold` | Umbral de probabilidad para reportar (por defecto, 0.55) |
| `--include-tests` | Analizar también el código de pruebas, que se omite por defecto |
| `--max-console` | Hallazgos detallados en consola (por defecto, 20; 0 = todos) |

La consola muestra los microservicios identificados con su tecnología, los archivos analizados, el número de hallazgos por severidad y por estado, y el detalle de cada hallazgo. El reporte HTML permite filtrar por microservicio, categoría, severidad y estado, y muestra las 20 categorías OWASP con su número de hallazgos y su estado de evaluación.

## 8. Limitaciones

1. **Estilo de las plantillas.** Los casos controlados son variaciones de plantillas escritas por el equipo. El modelo reconoce bien esas formas de escribir cada vulnerabilidad y su corrección, pero no toda la variedad del código real.
2. **Modismos de Benchmark.** Los coeficientes más grandes de la detección siguen siendo términos con los que Benchmark neutraliza el dato del usuario (`bar const`, `keyA`). No aparecen en microservicios, donde la decisión recae en los indicadores, pero ocupan capacidad del modelo.
3. **Suma lineal de evidencias.** Un control presente puede compensar una debilidad sin relación con él, y `cripto_fuerte` quedó con un coeficiente de signo contrario al esperado.
4. **Lo que falta en el código no se ve.** BOLA, BFLA y la asignación masiva se reconocen por la ausencia de un control, y la representación por tokens solo ve lo que está escrito. Por eso estos hallazgos se marcan para revisión manual.
5. **Dependencias.** Saber qué versión de una librería tiene CVE no se deduce del texto; A03 falla en prueba y en la prueba funcional. La consulta a una base de vulnerabilidades (OSV, NVD) no se implementó.
6. **Indicadores sin contexto.** Los indicadores son expresiones regulares: cuentan un saneamiento sin saber a qué operación protege y reconocen solo las formas previstas de cada patrón.
7. **Archivos de configuración completos.** Un archivo de configuración se analiza como un único fragmento y produce como máximo un hallazgo, aunque tenga varios problemas. En las definiciones OpenAPI largas, una operación insegura queda diluida entre las demás.
8. **Descubrimiento.** Spring Boot se identifica por `pom.xml`; en un proyecto con Gradle el código se analiza igual, pero el servicio aparece como "Java (Maven/Gradle)". `build.gradle`, `pyproject.toml` y `Pipfile` no se analizan como archivos de dependencias, y un OpenAPI en JSON minificado con nombre no estándar no se reconoce.
9. **Categorías no evaluadas.** API6, API9 y API10 no se pueden observar en el código de un archivo aislado.

## Conclusión

**Respuesta a la pregunta orientadora.** Un modelo de minería de datos construido con SEMMA permite identificar y clasificar posibles vulnerabilidades en proyectos de microservicios **con una fiabilidad útil para priorizar la revisión, pero no para sustituirla**:

- **Identificar**: detecta si un fragmento es vulnerable con F1 0.85 y AUC 0.93 en datos no vistos, con resultados estables entre validación cruzada, validación y prueba, y una exactitud de 0.83 en código con estilo de microservicio. Sobre un proyecto completo nunca visto encontró 18 de 23 vulnerabilidades sembradas en cuatro tecnologías distintas.
- **Clasificar**: reconoce la debilidad CWE en el 90 % de los fragmentos y, a través de ella, asigna las categorías de ambos estándares de forma coherente. Cubre en la práctica 8 categorías de OWASP Top 10:2025 y 7 de API Security Top 10:2023, por encima del mínimo exigido.
- **Declarar la incertidumbre**: el estado *pendiente de revisión* separa los hallazgos fiables (97.5 % de CWE correctos en prueba, 10 de 11 reales en la prueba funcional) de los dudosos, que concentran los errores. Esa separación es lo que hace utilizable la herramienta.

**Dónde está el límite.** El modelo funciona mejor cuanto más explícita es la señal en el código (llamadas criptográficas, consultas concatenadas, configuración de contenedores, excepciones devueltas al cliente) y peor cuando la vulnerabilidad depende de lo que falta o de la semántica del negocio (autorización por objeto o función, asignación masiva) o de información externa (CVE de dependencias). La evaluación muestra además que la variedad de los datos pesa más que el algoritmo: la mayor mejora del proyecto vino de ampliar las plantillas con otros estilos y lenguajes, no de cambiar de clasificador.

**Contribución del modelo frente a las reglas.** Los 63 indicadores son expresiones regulares, pero ninguno asigna una categoría: son características que el modelo pondera junto con 5000 términos del código. La decisión de si hay vulnerabilidad, de qué tipo y con qué confianza es siempre del clasificador entrenado, y la tipificación, la confianza y la línea de evidencia no existirían sin él.

**Trabajo futuro**, por impacto esperado: incorporar código etiquetado de proyectos reales (por ejemplo, correcciones de CVE en repositorios de microservicios); consultar las versiones de las dependencias en OSV o NVD; dividir las configuraciones y las definiciones OpenAPI por bloque u operación; normalizar los modismos de Benchmark y restringir el signo de los indicadores protectores; y añadir contexto sintáctico (AST) a los indicadores.

## Anexo: reproducción y entregables

| Entregable del enunciado | Dónde está |
|---|---|
| Repositorio con instalación y dependencias | `README.md`, `requirements.txt`, `pyproject.toml` |
| Dataset etiquetado, fuentes, diccionario y correspondencias OWASP | `data/dataset_vulnerabilidades.csv`, `data/mapeo_cwe_owasp.csv`, `docs/fase1_sample.md` |
| Notebooks SEMMA | `notebooks/01_sample.ipynb` a `05_assess.ipynb` |
| Modelo entrenado con su pipeline | `models/modelo.joblib`, `models/preprocesador.joblib` |
| Herramienta CLI | `vulnminer/` (`pip install -e .` instala el comando `vulnminer`) |
| Reportes JSON y HTML | `reports/prueba_funcional/reporte_vulnminer.json` y `.html` |
| Informe técnico | Este documento |
| Demostración funcional | `docs/guia_demostracion.md` |

Para reproducir todo el proceso:

```
python scripts/descargar_fuentes.py
python scripts/construir_dataset.py
python scripts/preprocesar.py
python scripts/auditar_sesgo.py
python scripts/entrenar.py
python scripts/prueba_funcional.py
vulnminer scan ejemplos/proyecto-prueba --standards owasp2025,api2023 --format json,html --output ./reportes
```
