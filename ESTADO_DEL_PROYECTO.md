# Estado del proyecto VulnMiner

Corte: 30 de noviembre de 2026. Compara lo implementado con el enunciado del **Laboratorio 1** (*Minería de datos aplicada a la clasificación de vulnerabilidades en arquitecturas de microservicios*) y con la **Tarea 1** (*Evaluación con LIME*).

## Historial de commits

| Commit | Contenido |
|---|---|
| `fdd6300` | Estructura inicial del proyecto y catálogo OWASP |
| `48b0efc` | Fase Sample: dataset etiquetado de 1541 registros |
| `c1a40c1` | Fase Explore: análisis exploratorio del dataset |
| `ba35f56` | Fase Modify: pipeline de preprocesamiento y matriz de características |
| `318c86e` | Auditoría de sesgo del dataset |
| `7125ffd` | Fases Model y Assess: entrenamiento, selección y evaluación del modelo |
| `24c038f` | Tarea 1: evaluación del modelo con LIME y mejora de la representación |
| `cd1e9eb` | Herramienta CLI `vulnminer` con reportes JSON y HTML |

Los commits están en `main` y todavía no se han subido al repositorio remoto.

---

## 1. Lo que ya está hecho

### 1.1 Laboratorio 1: fases SEMMA

| Fase | Puntos | Entregables | Dónde está | Estado |
|---|---|---|---|---|
| Sample | 2 | Dataset de 1541 registros (772 vulnerables y 769 seguros), diccionario de datos, descripción de fuentes, justificación del muestreo, tabla CWE–OWASP, partición sin fugas (67/16/17) | `data/`, `docs/fase1_sample.md`, `notebooks/01_sample.ipynb` | ✅ |
| Explore | 2 | Notebook, tablas descriptivas, las 5 visualizaciones mínimas, conclusiones de calidad | `notebooks/02_explore.ipynb`, `reports/figures/01–06` | ✅ |
| Modify | 2 | Scripts de limpieza, pipeline reproducible, matriz de 5054 características (TF-IDF + 46 indicadores + tipo de archivo), justificación, auditoría de sesgo | `vulnminer/features.py`, `scripts/preprocesar.py`, `scripts/auditar_sesgo.py`, `notebooks/03_modify.ipynb` | ✅ |
| Model | 4 | 3 algoritmos (regresión logística, SVM lineal, Random Forest) con búsqueda de hiperparámetros y validación cruzada agrupada, comparación, asignación de etiquetas OWASP, selección justificada, modelo serializado | `scripts/entrenar.py`, `vulnminer/modelo.py`, `notebooks/04_model.ipynb`, `models/modelo.joblib` | ✅ |
| Assess | 3 | Precisión, recall, F1, F1 macro, métricas por categoría, matrices de confusión, análisis de falsos positivos y negativos, sobreajuste, curva de aprendizaje | `notebooks/05_assess.ipynb`, `reports/evaluacion/` | ⚠️ Falta la prueba funcional sobre un proyecto no visto |

**Resultados principales del modelo (partición de prueba)**

| Métrica | Valor |
|---|---|
| Detección: F1 / precisión / recall | 0.815 / 0.783 / 0.850 |
| Detección: AUC-ROC | 0.913 |
| Tipificación CWE: exactitud / F1 macro | 0.916 / 0.885 |
| OWASP multietiqueta: F1 micro / macro (lectura estricta) | 0.648 / 0.476 |
| Exactitud de detección en Benchmark / en casos de estilo microservicio | 0.86 / 0.74 |

### 1.2 Laboratorio 1: requerimientos funcionales

| Código | Requerimiento | Estado | Observación |
|---|---|---|---|
| RF01 | Dataset con código vulnerable y no vulnerable | ✅ | 1541 registros, mínimo exigido: 500 |
| RF02 | Aplicar y documentar las 5 fases SEMMA | ✅ | Un notebook por fase |
| RF03 | Entrenar y comparar al menos 2 algoritmos | ✅ | 3 algoritmos |
| RF04 | Análisis estático para identificar patrones | ✅ | 46 indicadores, usados como características del modelo |
| RF05 | Clasificar según OWASP 2025 y API 2023 | ✅ | Varias etiquetas por hallazgo, obtenidas del CWE |
| RF06 | Identificar automáticamente los microservicios | ✅ | Por archivos marcadores; reconoce Spring Boot, FastAPI, Flask, NestJS, Express y Docker |
| RF07 | CLI ejecutable desde la raíz | ✅ | `vulnminer scan . --standards ... --format ... --output ...` |
| RF08 | Microservicio, archivo y línea de cada hallazgo | ✅ | La línea se elige con los coeficientes del modelo |
| RF09 | Reportes JSON y HTML | ✅ | El HTML es filtrable por servicio, categoría, severidad y estado |
| RF10 | Métricas y pruebas sobre proyectos no usados en el entrenamiento | ⚠️ | Métricas hechas; falta la prueba sobre un proyecto completo |

### 1.3 Laboratorio 1: otros requisitos del enunciado

| Requisito | Estado |
|---|---|
| Catálogo de las 20 categorías OWASP | ✅ `vulnminer/catalogo.py` |
| Categorías sin datos declaradas como no evaluadas (API6, API9, API10) | ✅ En el código, en `vulnminer info` y en los reportes |
| Al menos 2 lenguajes | ✅ Java y Python, más `application.yml`/`.properties`, `Dockerfile`, `docker-compose.yml`, `pom.xml` y `requirements.txt` |
| "Pendiente de revisión" cuando no hay evidencia suficiente | ✅ Umbral de confianza de categoría: 0.45 |
| Los 13 campos de cada hallazgo | ✅ |
| Confianza distinta de la severidad, y severidad justificada | ✅ `vulnminer/conocimiento.py` |
| Distinguir hallazgos potenciales de vulnerabilidades confirmadas | ✅ Estados y aviso de revisión manual |
| Usar el modelo sin reentrenar | ✅ |
| Resumen en consola con el formato del enunciado | ✅ |
| Sin LLM | ✅ |
| Repositorio con instrucciones de instalación | ✅ `README.md` y `pyproject.toml` (`pip install -e .`) |

### 1.4 Tarea 1: evaluación con LIME (cierra el 1 de diciembre de 2026 a las 13:00)

| Actividad | Ponderación | Estado | Dónde está |
|---|---|---|---|
| 1. Selección de 10 fragmentos (5 seguros y 5 vulnerables) de tipos distintos | 20 % | ✅ | `data/tarea1/fragmentos.py` |
| 2. Etiquetado manual con justificación técnica | (incluido en el 20 %) | ✅ | Sección 2 del notebook |
| 3. Evaluación: etiqueta real, predicción, probabilidades y resultado | 25 % | ✅ | `reports/tarea1/tabla_fragmentos.csv` |
| 4. LIME sobre al menos 3 predicciones vulnerables | 25 % | ✅ | 6 explicaciones: `reports/tarea1/lime_*.html`, `lime_original.png` |
| 5. Análisis de falsos positivos y negativos con sus causas | 20 % | ✅ | Sección 5 del notebook |
| 6. Mejora implementada con comparación antes y después | 10 % | ✅ | `reports/tarea1/comparacion_antes_despues.*`, `lime_mejorado.png` |
| Conclusiones sobre utilidad y limitaciones | entregable | ✅ | Sección 7 del notebook |

**Resultados:** 7 de 10 fragmentos correctos. Detecta los 5 vulnerables y comete 3 falsos positivos. La mejora (dar 4 veces más peso a los indicadores) sube el F1 en prueba de 0.815 a 0.840 y en los casos de estilo microservicio de 0.755 a 0.816. En los 10 fragmentos el resultado no cambia.

**Para entregar:** `notebooks/06_tarea1_lime.ipynb` y la carpeta `reports/tarea1/`.

---

## 2. Lo que falta hacer (Laboratorio 1)

### 2.1 Prioridad alta: calidad del modelo para la demostración

Estas correcciones salen del análisis de errores de la fase Assess, de las explicaciones LIME y de la prueba de la CLI sobre un proyecto de ejemplo. En esa prueba, el modelo marcó como vulnerable casi cualquier endpoint de Spring o FastAPI (incluido `/health`) y dejó como *pendientes* la inyección SQL, pickle, `subprocess` con shell y MD5, porque esas vulnerabilidades solo aparecen en el entrenamiento con el estilo de OWASP Benchmark.

| # | Tarea | Por qué | Impacto |
|---|---|---|---|
| 1 | **Ampliar los casos controlados** (`scripts/casos_controlados.py`) con SQLi, inyección de comandos, deserialización, hash débil y JWT escritos en **Spring Boot y FastAPI**, cada uno con su corrección (`?`/`:param`, `subprocess` con lista de argumentos, BCrypt/Argon2, `jwt.decode(..., algorithms=[...])`) | Romper la asociación "endpoint = vulnerable" y que el modelo reconozca estos tipos en estilo microservicio | Reejecutar `construir_dataset.py`, `preprocesar.py` y `entrenar.py`, volver a ejecutar los notebooks 01 a 05 y **revisar las cifras citadas en el texto** |
| 2 | **Más plantillas distintas para las categorías de API** (BOLA, BFLA, SSRF, asignación masiva) | En la partición de prueba hay aciertos en **3 de las 4 categorías de API** que exige la demostración (API2, API4 y API8); BOLA y BFLA se confunden entre sí | Igual que el punto 1 |
| 3 | **Adoptar la mejora de pesos de la Tarea 1** (indicadores × 4) en `scripts/entrenar.py` | Sube la exactitud en los casos de estilo microservicio de 0.74 a 0.81 | Reentrenar y actualizar los notebooks 04 y 05 |
| 4 | *(Opcional)* **Restringir el signo** de los indicadores con significado conocido, por ejemplo que `cripto_fuerte` solo pueda empujar hacia "seguro" | LIME mostró que `cripto_fuerte` tiene coeficiente positivo y que por eso BCrypt se marca como vulnerable | Bajo |
| 5 | *(Opcional)* **Revisar las dependencias contra una base de vulnerabilidades** (OSV o NVD) como regla complementaria para A03 | Ningún clasificador puede saber qué versión de una librería tiene CVE; en prueba, A03 tuvo 0 aciertos | Medio; el enunciado lo admite como componente complementario |

### 2.2 Prioridad alta: entregables pendientes

| # | Tarea | Detalle |
|---|---|---|
| 6 | **Proyecto de microservicios de prueba en el repositorio** (`ejemplos/proyecto-prueba/`) | Uno que no se haya usado en el entrenamiento, con Spring Boot, FastAPI, configuración y `docker-compose.yml`, y vulnerabilidades conocidas de al menos 5 categorías OWASP 2025 y 4 de API 2023. Ya hay uno de base, creado durante las pruebas de la CLI, que se puede copiar al repo |
| 7 | **Documentar la prueba funcional** (RF10) | Completar la sección 8 de `notebooks/05_assess.ipynb`: ejecutar `vulnminer scan` sobre el proyecto de prueba, comparar los hallazgos con las vulnerabilidades sembradas (aciertos, falsos positivos, falsos negativos) y guardar los reportes generados |
| 8 | **Informe técnico** | Problema, metodología SEMMA, arquitectura de la solución (dataset → pipeline → modelo en dos etapas → CLI), experimentos, resultados, limitaciones y conclusiones. Debe responder la pregunta orientadora del enunciado |

### 2.3 Prioridad media

| # | Tarea | Detalle |
|---|---|---|
| 9 | *(Opcional)* **Soporte mínimo de TypeScript/NestJS** | El enunciado menciona NestJS como posible tecnología del proyecto del docente. Hoy esos archivos se listan como "no soportados" y no se analizan. Con Java y Python ya se cumple el mínimo de 2 lenguajes |
| 10 | **Ensayar la demostración** | Ejecutar la herramienta sobre un proyecto desconocido, revisar el HTML en el navegador y preparar la explicación de los resultados y de las limitaciones |
| 11 | **Subir los commits** al repositorio remoto | `git push` |

### 2.4 Orden sugerido

1. Entregar la **Tarea 1**, que vence el 1 de diciembre a las 13:00.
2. Mejorar el **dataset y el modelo** (puntos 1, 2 y 3).
3. Preparar el **proyecto de prueba y la prueba funcional** (puntos 6 y 7).
4. Escribir el **informe técnico** (punto 8).
5. **Ensayar la demostración y hacer push** (puntos 10 y 11).

---

## 3. Limitaciones conocidas (para el informe y la demostración)

- **Generalización a código real.** La exactitud de detección cae de 0.86 en Benchmark a 0.74 en los casos de estilo microservicio. Parte de lo aprendido son modismos propios de Benchmark (`bar const`, `keyA`).
- **Sesgo del framework.** El vocabulario de Spring y FastAPI empuja hacia "vulnerable" porque en las plantillas de entrenamiento la versión vulnerable suele ser un controlador y la segura no.
- **Lo que falta en el código no se ve.** BOLA y BFLA se distinguen por el control que *falta* (propietario o rol), y un modelo basado en los tokens presentes no puede verlo.
- **Bolsa de palabras.** No captura el flujo de datos ni la puntuación (`+` frente a `?`), que es donde suele estar la diferencia entre el código vulnerable y su corrección.
- **Dependencias.** La vulnerabilidad de una versión concreta no se deduce del texto.
- **Indicadores sin contexto.** `validacion_entrada` cuenta cualquier saneamiento sin saber qué protege, y `cripto_fuerte` quedó con un coeficiente de signo contrario.

---

## 4. Comandos útiles

```powershell
# entorno (una vez)
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .

# reproducir todo el proceso
python scripts/descargar_fuentes.py
python scripts/construir_dataset.py
python scripts/preprocesar.py
python scripts/entrenar.py

# usar la herramienta
vulnminer info
vulnminer scan ruta\del\proyecto --standards owasp2025,api2023 --format json,html --output ./reportes
```
