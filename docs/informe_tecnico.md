# Informe técnico: VulnMiner

**Minería de datos aplicada a la clasificación de vulnerabilidades en arquitecturas de microservicios**

Laboratorio 1 de Desarrollo de Software Seguro, Universidad de las Fuerzas Armadas ESPE. Corte: 30 de noviembre de 2026.

## Resumen

VulnMiner es una herramienta de línea de comandos que analiza un repositorio de microservicios y reporta posibles vulnerabilidades clasificadas según OWASP Top 10:2025 y OWASP API Security Top 10:2023. Su componente central es un modelo de clasificación supervisada construido con la metodología SEMMA a partir de 2383 fragmentos de código y configuración etiquetados. El modelo tiene dos etapas: una SVM lineal calibrada decide si un fragmento es vulnerable y otra identifica la debilidad CWE; las categorías OWASP se derivan del CWE con una tabla de correspondencias documentada.

En la partición de prueba (385 registros no usados en ninguna decisión) la detección alcanza F1 0.846 y AUC-ROC 0.929, y la tipificación acierta el CWE en el 90 % de los fragmentos. Sobre un proyecto de cuatro microservicios escrito aparte, con 23 vulnerabilidades sembradas, la herramienta detecta 18, cubre 8 categorías de Top 10:2025 y 7 de API Security Top 10:2023, y 10 de sus 11 hallazgos con categoría son vulnerabilidades reales. Los hallazgos sin evidencia suficiente para asignar categoría se marcan como *pendientes de revisión*, y ahí se concentran 9 de los 10 falsos positivos.

## 1. Problema

Las arquitecturas de microservicios reparten la lógica de una aplicación entre servicios escritos en lenguajes y frameworks distintos, cada uno con su código, su configuración, sus dependencias y su definición de API. Revisar la seguridad de un proyecto así a mano es lento, y las herramientas de análisis estático basadas en reglas cubren bien algunos patrones pero necesitan una regla por cada forma de escribir cada vulnerabilidad.

El laboratorio plantea otra aproximación: aprender de ejemplos etiquetados qué distingue el código vulnerable del seguro y usar ese modelo para clasificar los fragmentos de un proyecto nuevo. La pregunta orientadora es:

> ¿En qué medida un modelo de minería de datos desarrollado mediante la metodología SEMMA permite identificar y clasificar posibles vulnerabilidades de seguridad en proyectos basados en arquitecturas de microservicios, conforme a OWASP Top 10:2025 y OWASP API Security Top 10:2023?

Las restricciones del enunciado condicionan el diseño: el componente central debe ser un modelo entrenado y evaluado (no se aceptan soluciones que solo ejecuten analizadores existentes o reglas manuales, ni LLM), la herramienta debe analizar el proyecto sin reentrenar y cada hallazgo debe llevar ubicación, evidencia, categorías de ambos estándares, CWE, confianza, severidad justificada, recomendación y estado de verificación.

## 2. Metodología

Cada fase de SEMMA tiene un notebook en `notebooks/` y su procesamiento vive en scripts y en el paquete `vulnminer/`, de modo que la herramienta reutiliza exactamente el mismo código que el entrenamiento. Todos los procesos aleatorios usan la semilla 42.

### 2.1 Sample

**Fuentes.** Se combinaron tres fuentes, descritas en `docs/fase1_sample.md`:

| Fuente | Registros | Aporte |
|---|---|---|
| OWASP Benchmark Java 1.2 | 535 | Inyecciones (SQL, comandos, LDAP, XPath), XSS, path traversal, criptografía y hash débiles, aleatoriedad, cookies, límites de confianza. Muchos casos seguros contienen la llamada peligrosa pero el dato nunca llega a ella |
| OWASP Benchmark Python 0.1 | 541 | Lo anterior en Flask, más inyección de código, deserialización, redirecciones abiertas y XXE |
| Casos controlados del equipo | 1307 | Riesgos de API (BOLA, BFLA, SSRF, asignación masiva, consumo de recursos), autenticación, excepciones, registro, configuración y dependencias, y las debilidades de Benchmark con estilo de microservicio |

Los casos controlados se generan con 313 plantillas en Spring Boot, FastAPI, NestJS (TypeScript), Express (JavaScript), `application.yml`/`.properties`, `Dockerfile`, `docker-compose.yml`, OpenAPI (YAML y JSON), `pom.xml`, `requirements.txt` y `package.json`. Cada plantilla vulnerable tiene una versión corregida con la misma forma (mismo framework, mismo endpoint) en la que solo cambia el control de seguridad, y se instancia cinco veces variando entidades, rutas y nombres de servicio de forma balanceada entre las clases.

**Muestreo.** Benchmark está muy desbalanceado por categoría (504 casos de inyección SQL frente a 35 de XPath en Java), así que se aplicó un muestreo estratificado con tope de 25 casos por pareja (categoría, etiqueta). Después se eliminaron 270 duplicados exactos. El dataset final tiene 2383 registros, 1197 vulnerables y 1186 seguros, en cuatro lenguajes y ocho formatos de configuración.

**Etiquetas.** Cada registro tiene un CWE y, si es vulnerable, sus categorías OWASP derivadas de `data/mapeo_cwe_owasp.csv` (36 CWE). La correspondencia con Top 10:2025 sigue la lista oficial de OWASP; la de API Security 2023, que no publica una tabla completa, combina los CWE citados en cada riesgo con el criterio del equipo, marcado como tal en la tabla. El dataset cubre las 10 categorías de Top 10:2025 y 7 de API Security 2023. **API6, API9 y API10 se declaran no evaluadas**: dependen de la lógica de negocio, del inventario de despliegue o de la confianza en APIs de terceros, y nada de eso se observa en un archivo aislado.

**Partición.** 70/15/15 recomendado; se obtuvo 68/15/16 (1630, 368 y 385 registros). Benchmark se parte de forma estratificada; los casos controlados se reparten por **plantillas completas**, para que las variantes casi idénticas de un mismo ejemplo no queden a la vez en entrenamiento y prueba.

### 2.2 Explore

El análisis exploratorio (`02_explore.ipynb`) encontró que las clases binarias están equilibradas, pero las categorías no: A05 tiene 314 ejemplos y A03 solo 20. También encontró tres problemas que condicionaron las fases siguientes:

- **Fugas de etiqueta.** Benchmark incluye el nombre de la categoría en las rutas (`/sqli-00/`), una cabecera de licencia común y literales de relleno (`bobs_your_uncle`, `This_should_always_happen`) asociados a una clase.
- **La longitud delata la fuente y, en parte, la clase**, porque las correcciones añaden código. Por eso no es una característica del modelo.
- **Ningún patrón por sí solo separa las clases**, sobre todo en Benchmark, donde muchos pares solo difieren en el flujo de datos.

### 2.3 Modify

El pipeline (`vulnminer/features.py`, `scripts/preprocesar.py`) es un `ColumnTransformer` ajustado solo con entrenamiento:

1. **Limpieza**: elimina comentarios respetando las cadenas, nombres de categoría, identificadores de Benchmark y literales de relleno (sustituidos por `"CONST"`).
2. **Tokenización propia de código**: identificadores completos y partidos en subpalabras (`executeQuery` → `execute`, `query`), números como `NUM`, versiones conservadas (`VER_2_14_1`) y símbolos relevantes (`+`, `${`).
3. **Tres bloques de características** (5075 columnas):
   - TF-IDF de unigramas y bigramas (5000 términos).
   - **63 indicadores de seguridad**: conteos de patrones agrupados según las características que sugiere el enunciado (consultas dinámicas y parametrizadas, criptografía, autenticación y autorización, tokens y credenciales, validación de entradas, archivos y rutas, endpoints REST, excepciones, registro, configuración y contenedores, dependencias y definiciones OpenAPI). Se escalan con `MaxAbsScaler` y se **multiplican por 4** para que pesen frente a los 5000 términos de TF-IDF.
   - Tipo de archivo en one-hot (12 tipos).
4. **Desbalance**: sobremuestreo aleatorio de los estratos más pequeños del entrenamiento (no SMOTE, que interpolaría vectores de código imposibles).

Los indicadores son **características de entrada**: no asignan categorías ni deciden nada por sí solos; el modelo aprende cuánto pesa cada uno. Es la forma en que el enunciado admite el análisis estático, como componente complementario.

Una **auditoría de sesgo** (`scripts/auditar_sesgo.py`) comprobó que los metadatos no revelan la etiqueta, que las entidades de las plantillas son independientes de la clase y que las características que más usa un clasificador lineal son indicadores con sentido de seguridad.

### 2.4 Model

**Diseño en dos etapas** (`vulnminer/modelo.py`):

1. **Detección**: clasificador binario de "vulnerable".
2. **Tipificación**: clasificador multiclase del CWE, entrenado con vulnerables y seguros (un fragmento seguro está etiquetado con la debilidad que evita, lo que duplica los datos por CWE).
3. **Etiquetado OWASP**: el CWE predicho se traduce a las categorías de ambos estándares con la tabla de correspondencias. Si la confianza del CWE está por debajo del umbral de categoría, el hallazgo queda como *pendiente de revisión* y el CWE solo se sugiere.

**Algoritmos comparados**: regresión logística, SVM lineal y Random Forest, con búsqueda de hiperparámetros por validación cruzada estratificada y **agrupada por plantilla** (`StratifiedGroupKFold`, 5 pliegues), pesos de clase balanceados y comparación final en la partición de validación. El procedimiento completo está en `scripts/entrenar.py`; el modelo final se reentrena con entrenamiento y validación y se serializa en `models/modelo.joblib` junto con el preprocesador, la tabla CWE–OWASP y los umbrales.

### 2.5 Assess

La evaluación (`05_assess.ipynb`) usa el modelo serializado, el mismo que carga la CLI, sobre la partición de prueba: métricas de detección y tipificación, métricas multietiqueta (F1 micro y macro, Hamming, coincidencia exacta) en lectura estricta y con sugerencias, desempeño por categoría, por fuente y por tipo de archivo, análisis de falsos positivos y negativos con la contribución de cada característica, sobreajuste, curva de aprendizaje y utilidad del estado *pendiente de revisión*. La sección 8 añade la **prueba funcional de la CLI** sobre un proyecto completo no visto.

## 3. Arquitectura de la solución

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

**Ejecución.** Desde la raíz del proyecto, con una única instrucción:

```
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

**Componentes de la herramienta** (`vulnminer/`):

| Módulo | Función |
|---|---|
| `descubrimiento.py` | Identifica cada microservicio por sus archivos de proyecto (`pom.xml`, `package.json`, `requirements.txt`, `Dockerfile`...), reconoce Spring Boot, FastAPI, Flask, NestJS, Express y Docker, y clasifica los archivos por tipo. Las definiciones OpenAPI se reconocen por nombre o por contenido |
| `fragmentos.py` | Divide cada archivo con la misma granularidad que el entrenamiento: métodos de Java (con la cabecera de la clase como contexto), funciones de Python y métodos o manejadores de TypeScript y JavaScript; la configuración se analiza completa |
| `modelo.py` | Carga el modelo y predice probabilidad de vulnerable, CWE, confianza, CWE alternativo, categorías y estado |
| `analisis.py` | Orquesta el análisis y localiza la **línea de evidencia**: transforma cada línea del fragmento y elige la que más contribuye a la predicción según los coeficientes del propio modelo |
| `conocimiento.py` | Base de conocimiento por CWE: descripción, severidad base ajustada al contexto (por ejemplo, si está expuesto en un endpoint), justificación y recomendación de remediación. No decide si hay vulnerabilidad |
| `reportes.py` | Resumen en consola con el formato del enunciado, JSON y HTML filtrable por microservicio, categoría, severidad y estado |
| `catalogo.py` | Las 20 categorías de ambos estándares, con las no evaluadas y su motivo |

**Cada hallazgo** incluye los 13 campos que pide el enunciado: identificador, microservicio, archivo, línea, descripción, evidencia (línea señalada, contexto, indicadores activados y términos que más pesaron), categoría OWASP Top 10:2025, categoría API Security 2023 cuando corresponde, CWE, confianza del modelo, severidad con su justificación, recomendación y estado. **La confianza y la severidad son independientes**: la confianza dice qué tan seguro está el modelo de que el patrón existe; la severidad, qué tan grave sería. Los estados distinguen hallazgos potenciales de vulnerabilidades confirmadas: *Requiere verificación* (categoría asignada con confianza suficiente) y *Pendiente de revisión* (el modelo ve un problema pero no está seguro del tipo); además, las debilidades que dependen de la lógica de negocio o del contexto de ejecución (autorización por objeto y por función, asignación masiva, consumo de recursos, límites de confianza, intentos de autenticación y registro de eventos) se marcan como de revisión manual, como pide el enunciado.

## 4. Experimentos

Todas las decisiones se tomaron con validación cruzada agrupada sobre entrenamiento o con la partición de validación; la de prueba solo se usó en la fase Assess.

### 4.1 Peso de los indicadores

Con los indicadores sin ponderar, los 5000 términos de TF-IDF dominaban y el modelo aprendía vocabulario de los frameworks. Las explicaciones LIME de la Tarea 1 lo mostraron, y la ponderación se eligió con validación cruzada (F1 de detección, regresión logística):

| Peso | 1 | 2 | 4 | 8 |
|---|---|---|---|---|
| F1 en validación cruzada (mejor `C`) | 0.741 | 0.755 | **0.768** | 0.759 |

### 4.2 Comparación de algoritmos

| Etapa | Algoritmo | F1 validación cruzada | Validación | Elegido |
|---|---|---|---|---|
| Detección | Regresión logística (`C = 100`) | 0.768 | F1 0.810, AUC 0.900 | |
| Detección | **SVM lineal (`C = 10`)** | 0.748 | F1 0.809, AUC **0.903** | ✔ |
| Detección | Random Forest | 0.630 | F1 0.668, AUC 0.686 | |
| Tipificación | Regresión logística (`C = 100`) | 0.769 | F1 macro 0.759 | |
| Tipificación | **SVM lineal (`C = 1`)** | 0.802 | F1 macro **0.821** | ✔ |
| Tipificación | Random Forest | 0.847 | F1 macro 0.817 | |

Los criterios se fijaron antes de comparar: AUC-ROC en validación para la detección (el umbral se ajusta después y la probabilidad se reporta como confianza) y F1 macro en validación para la tipificación (todos los CWE pesan igual). En la detección la SVM y la regresión logística están empatadas en la práctica; Random Forest queda muy por debajo con características dispersas de alta dimensión. En la tipificación Random Forest lidera en validación cruzada, pero la SVM lo supera por poco en validación. La SVM se calibra con sigmoide para producir probabilidades; sigue siendo lineal, así que sus coeficientes se interpretan y sirven para localizar la línea de evidencia.

### 4.3 Sobremuestreo, umbrales y etiquetado

- **Sobremuestreo**: mejora la detección (F1 0.809 → 0.818) y no la tipificación (0.821 → 0.818); se usa solo en la detección.
- **Umbral de detección**: 0.55, el de mayor F1 en validación (0.835).
- **Umbral de categoría**: 0.55, el menor con el que al menos el 95 % de las categorías asignadas en validación son correctas (97 %); deja como pendientes uno de cada cinco hallazgos.
- **Estrategia de etiquetado**: se comparó derivar las etiquetas del CWE (A) con un clasificador por etiqueta OWASP (B). Sin umbral de categoría, A iguala o supera a B (F1 macro 0.63 frente a 0.61); con el umbral, A baja a 0.48 porque los pendientes cuentan como error. Se eligió A porque entrega el CWE, produce combinaciones coherentes con la tabla y permite el estado *pendiente de revisión* con una exactitud conocida.

### 4.4 Ampliación del dataset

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

## 5. Resultados

### 5.1 Partición de prueba

| Métrica | Valor |
|---|---|
| Detección: precisión / recall / F1 | 0.842 / 0.851 / 0.846 |
| Detección: AUC-ROC | 0.929 |
| Tipificación CWE: exactitud / F1 macro | 0.901 / 0.839 |
| OWASP multietiqueta, lectura estricta: F1 micro / F1 macro / Hamming / coincidencia exacta | 0.737 / 0.591 / 0.018 / 0.787 |
| Exactitud de detección: Benchmark Java / Benchmark Python / casos controlados | 0.86 / 0.86 / 0.83 |
| CWE correcto en hallazgos *Requiere verificación* / *Pendiente de revisión* | 97.5 % / 47 % |

**Por categoría**, las mejor clasificadas son A10 excepciones y API4 consumo de recursos (F1 1.00), A06 diseño inseguro (0.94), A05 inyección (0.82), API8 configuración (0.80), A01 control de acceso (0.79), A04 criptografía (0.78) y A02 configuración (0.77). Las más débiles son A07 y API2 autenticación, A03 dependencias, A09 registro y API3 asignación masiva, que en prueba dependen de una o dos plantillas. Hay clasificaciones correctas en 7 categorías de Top 10:2025 y 6 de API Security 2023 (se exigen 5 y 4).

**Estabilidad.** Las tres estimaciones sobre datos no vistos son coherentes (detección: validación cruzada 0.75, validación 0.82, prueba 0.85), así que la selección no sobreajustó la partición de validación. El modelo sí memoriza el entrenamiento (F1 0.97), y la curva de aprendizaje empieza a aplanarse: lo que limita al modelo es la variedad de los datos, no su cantidad.

### 5.2 Prueba funcional

Para medir el comportamiento de la herramienta sobre un proyecto completo se escribió, después de fijar el modelo, `ejemplos/proyecto-prueba/`: un `api-gateway` en Express, un `user-service` en NestJS, un `product-service` en Spring Boot, un `order-service` en FastAPI, una definición OpenAPI y un `docker-compose.yml`. Ninguno de sus archivos se usó para entrenar ni para ajustar umbrales, y su código no se copió de las plantillas. Tiene 23 vulnerabilidades sembradas que cubren las 10 categorías de Top 10:2025 y 7 de API Security 2023, junto con código correcto para medir falsos positivos. `scripts/prueba_funcional.py` ejecuta el mismo análisis que `vulnminer scan` y compara el resultado con la lista de referencia.

| Medida | Valor |
|---|---|
| Microservicios / archivos / fragmentos analizados | 4 / 44 / 76 (0.24 s) |
| Vulnerabilidades detectadas | **18 de 23** (recall 0.78) |
| Hallazgos / falsos positivos | 28 / 10 (precisión 0.64) |
| En las detectadas: línea exacta / CWE / OWASP 2025 / API 2023 correctos | 12 / 13 / 14 / 13 |
| Hallazgos *Requiere verificación* que son vulnerabilidades reales | **10 de 11** |
| Falsos positivos que quedaron *Pendiente de revisión* | **9 de 10** |
| Categorías detectadas: Top 10:2025 / API 2023 | **8 de 10 / 7 de 7 sembradas** |

Los cinco falsos negativos tienen causas identificadas: dos archivos de dependencias (A03), una inyección de comandos cuyo endpoint comprueba el rol del usuario (el indicador de control de roles "tapa" la inyección), un registro de datos de tarjeta que el indicador de datos sensibles no reconoce y una operación sin autenticación diluida en una definición OpenAPI de 120 líneas. Los falsos positivos son sobre todo endpoints de Spring con parámetros (el sesgo "endpoint con parámetro = vulnerable", reducido pero no eliminado) y archivos de infraestructura con probabilidades justo sobre el umbral. Los reportes generados están en `reports/prueba_funcional/`.

## 6. Limitaciones

1. **Estilo de las plantillas.** Los casos controlados son variaciones de plantillas escritas por el equipo. El modelo reconoce bien esas formas de escribir cada vulnerabilidad y su corrección, pero no toda la variedad del código real.
2. **Modismos de Benchmark.** Los coeficientes más grandes de la detección siguen siendo términos con que Benchmark neutraliza el dato del usuario (`bar const`, `keyA`). No aparecen en microservicios, donde la decisión recae en los indicadores, pero ocupan capacidad del modelo.
3. **Suma lineal de evidencias.** Un control presente puede compensar una debilidad sin relación con él, y `cripto_fuerte` quedó con un coeficiente de signo contrario al esperado.
4. **Lo que falta en el código no se ve.** BOLA, BFLA y la asignación masiva se reconocen por la ausencia de un control, y la representación por tokens solo ve lo que está escrito. Por eso estos hallazgos se marcan para revisión manual.
5. **Dependencias.** Saber qué versión de una librería tiene CVE no se deduce del texto; A03 falla en prueba y en la prueba funcional. La consulta a una base de vulnerabilidades (OSV, NVD) no se implementó.
6. **Indicadores sin contexto.** Los indicadores son expresiones regulares: cuentan un saneamiento sin saber a qué operación protege y reconocen solo las formas previstas de cada patrón.
7. **Granularidad de OpenAPI.** Las definiciones se analizan completas, y una operación insegura queda diluida entre las demás.
8. **Categorías no evaluadas.** API6, API9 y API10 no se pueden observar en el código de un archivo aislado.

## 7. Conclusiones

**Respuesta a la pregunta orientadora.** Un modelo de minería de datos construido con SEMMA permite identificar y clasificar posibles vulnerabilidades en proyectos de microservicios **con una fiabilidad útil para priorizar la revisión, pero no para sustituirla**:

- **Identificar**: detecta si un fragmento es vulnerable con F1 0.85 y AUC 0.93 en datos no vistos, con resultados estables entre validación cruzada, validación y prueba, y una exactitud de 0.83 en código con estilo de microservicio. Sobre un proyecto completo nunca visto encontró 18 de 23 vulnerabilidades sembradas en cuatro tecnologías distintas.
- **Clasificar**: reconoce la debilidad CWE en el 90 % de los fragmentos y, a través de ella, asigna las categorías de ambos estándares de forma coherente. Cubre en la práctica 8 categorías de OWASP Top 10:2025 y 7 de API Security Top 10:2023, por encima del mínimo exigido.
- **Declarar la incertidumbre**: el estado *pendiente de revisión* separa los hallazgos fiables (97.5 % de CWE correctos en prueba, 10 de 11 reales en la prueba funcional) de los dudosos, que concentran los errores. Esa separación es lo que hace utilizable la herramienta.

**Dónde está el límite.** El modelo funciona mejor cuanto más explícita es la señal en el código (llamadas criptográficas, consultas concatenadas, configuración de contenedores, excepciones devueltas al cliente) y peor cuando la vulnerabilidad depende de lo que falta o de la semántica del negocio (autorización por objeto o función, asignación masiva) o de información externa (CVE de dependencias). La evaluación muestra además que la variedad de los datos pesa más que el algoritmo: la mayor mejora del proyecto vino de ampliar las plantillas con otros estilos y lenguajes, no de cambiar de clasificador.

**Contribución del modelo frente a las reglas.** Los 63 indicadores son expresiones regulares, pero ninguno asigna una categoría: son características que el modelo pondera junto con 5000 términos del código. La decisión de si hay vulnerabilidad, de qué tipo y con qué confianza es siempre del clasificador entrenado, y la tipificación, la confianza y la línea de evidencia no existirían sin él.

**Trabajo futuro**, por impacto esperado: incorporar código etiquetado de proyectos reales (por ejemplo, correcciones de CVE en repositorios de microservicios); consultar las versiones de las dependencias en OSV o NVD; dividir las definiciones OpenAPI por operación; normalizar los modismos de Benchmark y restringir el signo de los indicadores protectores; y añadir contexto sintáctico (AST) a los indicadores.

## 8. Reproducción y entregables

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

```
python scripts/descargar_fuentes.py    # fuentes de OWASP Benchmark
python scripts/construir_dataset.py    # Sample
python scripts/preprocesar.py          # Modify
python scripts/auditar_sesgo.py        # auditoría de sesgo
python scripts/entrenar.py             # Model
python scripts/prueba_funcional.py     # prueba funcional de la CLI
vulnminer scan ejemplos/proyecto-prueba --standards owasp2025,api2023 --format json,html --output ./reportes
```
