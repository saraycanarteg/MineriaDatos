# Estado del proyecto VulnMiner

Corte: 30 de noviembre de 2026. Compara lo implementado con el enunciado del **Laboratorio 1** (*Minería de datos aplicada a la clasificación de vulnerabilidades en arquitecturas de microservicios*) y con la **Tarea 1** (*Evaluación con LIME*).

## Fechas de entrega

| Entrega | Cierre |
|---|---|
| Tarea 1 (LIME) | **Martes 1 de diciembre de 2026, 13:00** |
| Laboratorio 1 | **Sábado 5 de diciembre de 2026, 00:00** (es decir, hasta el final del viernes 4). Reemplaza la fecha del PDF (26 de noviembre) |

## Ajustes según la página de la tarea en la plataforma

El gráfico de referencia de la plataforma aclaraba que el proyecto de la demostración probablemente incluye un **servicio NestJS** (`.ts`, `.js`) y **definiciones OpenAPI**. Ambos puntos quedaron resueltos: la herramienta analiza TypeScript, JavaScript y OpenAPI (YAML y JSON), y el modelo se reentrenó con ejemplos de esos tipos.

## Historial de commits

| Commit | Contenido |
|---|---|
| `fdd6300` | Estructura inicial del proyecto y catálogo OWASP |
| `48b0efc` | Fase Sample: dataset etiquetado de 1541 registros |
| `c1a40c1` | Fase Explore: análisis exploratorio del dataset |
| `ba35f56` | Fase Modify: pipeline de preprocesamiento y matriz de características |
| `318c86e` | Auditoría de sesgo del dataset |
| `920ee24` | Fases Model y Assess: entrenamiento, selección y evaluación del modelo |
| `90e401f` | Tarea 1: evaluación del modelo con LIME y mejora de la representación |
| `3fe49e7` | Herramienta CLI `vulnminer` con reportes JSON y HTML |
| `39faa85` | Estado del proyecto: avance respecto al enunciado y tareas pendientes |
| `fd4a75d` | Dataset ampliado: NestJS, Express, OpenAPI y Benchmark en estilo microservicio |
| `da7fab4` | Soporte de TypeScript, JavaScript y OpenAPI; indicadores con peso 4 |
| `4be3101` | Reentrenamiento del modelo con el dataset ampliado |
| `e35c5b0` | Fase Assess: evaluación del nuevo modelo y prueba funcional de la CLI |
| (último) | Documentación: informe técnico, guía de la demostración, README y estado del proyecto |

Los commits hasta `39faa85` ya están en `origin/main`. Los cinco commits del laboratorio (desde `fd4a75d`) están en `main` local y **falta el `git push`**.

---

## 1. Lo que ya está hecho

### 1.1 Laboratorio 1: fases SEMMA

| Fase | Puntos | Entregables | Dónde está | Estado |
|---|---|---|---|---|
| Sample | 2 | Dataset de 2383 registros (1197 vulnerables y 1186 seguros) en Java, Python, TypeScript, JavaScript y 8 formatos de configuración; diccionario de datos, descripción de fuentes, justificación del muestreo, tabla CWE–OWASP (36 CWE), partición sin fugas (68/15/16) | `data/`, `docs/fase1_sample.md`, `notebooks/01_sample.ipynb` | ✅ |
| Explore | 2 | Notebook, tablas descriptivas, las 5 visualizaciones mínimas, conclusiones de calidad | `notebooks/02_explore.ipynb`, `reports/figures/01–06` | ✅ |
| Modify | 2 | Scripts de limpieza, pipeline reproducible, matriz de 5075 características (TF-IDF + 63 indicadores ×4 + 12 tipos de archivo), justificación, auditoría de sesgo | `vulnminer/features.py`, `scripts/preprocesar.py`, `scripts/auditar_sesgo.py`, `notebooks/03_modify.ipynb` | ✅ |
| Model | 4 | Comparación del peso de los indicadores; 3 algoritmos (regresión logística, SVM lineal, Random Forest) con búsqueda de hiperparámetros y validación cruzada agrupada; sobremuestreo; umbrales; comparación de estrategias de etiquetado OWASP; selección justificada; modelo serializado | `scripts/entrenar.py`, `vulnminer/modelo.py`, `notebooks/04_model.ipynb`, `models/modelo.joblib` | ✅ |
| Assess | 3 | Métricas de detección, tipificación y multietiqueta; métricas por categoría, fuente y tipo de archivo; matrices de confusión; análisis de falsos positivos y negativos; sobreajuste; curva de aprendizaje; **prueba funcional de la CLI sobre un proyecto no visto (sección 8)** | `notebooks/05_assess.ipynb`, `reports/evaluacion/`, `reports/prueba_funcional/` | ✅ |

**Resultados principales del modelo (partición de prueba, 385 registros)**

| Métrica | 1.ª versión | Actual |
|---|---|---|
| Detección: F1 / precisión / recall | 0.815 / 0.783 / 0.850 | **0.846 / 0.842 / 0.851** |
| Detección: AUC-ROC | 0.913 | **0.929** |
| Tipificación CWE: exactitud / F1 macro | 0.916 / 0.885 | 0.901 / 0.839 |
| OWASP multietiqueta: F1 micro / macro (lectura estricta) | 0.648 / 0.476 | **0.737 / 0.591** |
| Exactitud de detección en Benchmark / en casos de estilo microservicio | 0.86 / 0.74 | 0.86 / **0.83** |
| Categorías con aciertos en prueba: OWASP 2025 / API 2023 | 8 / 3 | 7 / **6** |

Modelo final: detección con SVM lineal calibrada (`C = 10`, sobremuestreo, umbral 0.55) y tipificación con SVM lineal calibrada (`C = 1`, umbral de categoría 0.55).

**Prueba funcional** (`ejemplos/proyecto-prueba`, 4 microservicios en Express, NestJS, Spring Boot y FastAPI, más OpenAPI y Docker Compose; 23 vulnerabilidades sembradas): 18 detectadas, 28 hallazgos, 10 falsos positivos (9 marcados como *pendientes de revisión*), 10 de 11 hallazgos *Requiere verificación* son reales, y se detectan categorías de 8 de 10 de OWASP Top 10:2025 y 7 de API Security Top 10:2023.

### 1.2 Laboratorio 1: requerimientos funcionales

| Código | Requerimiento | Estado | Observación |
|---|---|---|---|
| RF01 | Dataset con código vulnerable y no vulnerable | ✅ | 2383 registros, mínimo exigido: 500 |
| RF02 | Aplicar y documentar las 5 fases SEMMA | ✅ | Un notebook por fase |
| RF03 | Entrenar y comparar al menos 2 algoritmos | ✅ | 3 algoritmos en las dos etapas |
| RF04 | Análisis estático para identificar patrones | ✅ | 63 indicadores, usados como características del modelo (no asignan categorías) |
| RF05 | Clasificar según OWASP 2025 y API 2023 | ✅ | Varias etiquetas por hallazgo, obtenidas del CWE |
| RF06 | Identificar automáticamente los microservicios | ✅ | Por archivos marcadores; reconoce Spring Boot, FastAPI, Flask, NestJS, Express y Docker |
| RF07 | CLI ejecutable desde la raíz | ✅ | `vulnminer scan . --standards ... --format ... --output ...` |
| RF08 | Microservicio, archivo y línea de cada hallazgo | ✅ | La línea se elige con los coeficientes del modelo; exacta en 12 de 18 detecciones de la prueba funcional |
| RF09 | Reportes JSON y HTML | ✅ | El HTML es filtrable por servicio, categoría, severidad y estado |
| RF10 | Métricas y pruebas sobre proyectos no usados en el entrenamiento | ✅ | Partición de prueba y prueba funcional (sección 8 del notebook 05) |

### 1.3 Laboratorio 1: otros requisitos del enunciado

| Requisito | Estado |
|---|---|
| Catálogo de las 20 categorías OWASP | ✅ `vulnminer/catalogo.py` |
| Categorías sin datos declaradas como no evaluadas (API6, API9, API10) | ✅ En el código, en `vulnminer info` y en los reportes |
| Al menos 2 lenguajes | ✅ Java, Python, TypeScript y JavaScript, más `application.yml`/`.properties`, `Dockerfile`, `docker-compose.yml`, OpenAPI, `pom.xml`, `requirements.txt` y `package.json` |
| Definiciones de API (OpenAPI) | ✅ YAML y JSON, reconocidas por nombre o contenido, con indicadores propios y ejemplos en el dataset |
| "Pendiente de revisión" cuando no hay evidencia suficiente | ✅ Umbral de confianza de categoría: 0.55 (97 % de CWE correctos en las categorías asignadas en validación) |
| Los 13 campos de cada hallazgo | ✅ |
| Confianza distinta de la severidad, y severidad justificada | ✅ `vulnminer/conocimiento.py` |
| Distinguir hallazgos potenciales de vulnerabilidades confirmadas | ✅ Estados y aviso de revisión manual |
| Usar el modelo sin reentrenar | ✅ |
| Resumen en consola con el formato del enunciado | ✅ |
| Sin LLM | ✅ |
| Repositorio con instrucciones de instalación | ✅ `README.md` y `pyproject.toml` (`pip install -e .`) |
| Informe técnico | ✅ `docs/informe_tecnico.md` |
| Demostración funcional | ✅ Preparada: `docs/guia_demostracion.md`; ensayada sobre el proyecto de prueba y sobre otro proyecto NestJS externo |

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

**Para entregar:** `notebooks/06_tarea1_lime.ipynb` y la carpeta `reports/tarea1/`. La Tarea 1 se ejecutó con el dataset y el modelo de la primera versión (commit `90e401f`). Los cambios del laboratorio no tocan el notebook ni sus resultados guardados, pero el notebook ya no se puede volver a ejecutar sobre la versión actual, porque el modelo cambió. Para reproducirlo, o si se entrega el enlace del repositorio, conviene apuntar a ese commit.

---

## 2. Tareas del laboratorio realizadas el 30 de noviembre

| # | Tarea | Estado | Resultado |
|---|---|---|---|
| 1 | **Soporte de TypeScript/NestJS y JavaScript/Express** | ✅ | Plantillas vulnerables y corregidas de todas las categorías (`scripts/plantillas_node.py`), tipos `typescript`/`javascript`, limpieza de comentarios `//` y `/* */`, indicadores con la sintaxis de NestJS y Express, fragmentación por método o manejador, `package.json` con versiones vulnerables |
| 2 | **Definiciones OpenAPI** | ✅ | Plantillas YAML y JSON (`scripts/plantillas_openapi.py`): operaciones sin `security` (CWE-306), servidores `http://` (CWE-319), esquemas sin límites (CWE-770), endpoints administrativos sin scopes (CWE-285), propiedades sensibles escribibles (CWE-915); detección de `openapi.json`/`swagger.json` por nombre o contenido; 8 indicadores propios |
| 3 | **Casos controlados de Benchmark en estilo microservicio** | ✅ | SQLi, inyección de comandos, deserialización, hash y cifrado débiles, aleatoriedad, path traversal, XSS, XXE, redirecciones, inyección de código y cookies en Spring Boot y FastAPI, con su corrección (`scripts/plantillas_microservicios.py`). Dataset reconstruido, modelo reentrenado, notebooks 01–05 ejecutados de nuevo y cifras del texto revisadas |
| 4 | **Más plantillas de API** (BOLA, BFLA, SSRF, asignación masiva) | ✅ | Variantes nuevas en los cuatro frameworks. En prueba, la confusión BOLA/BFLA desapareció casi por completo y SSRF pasó de 0 a 100 % de aciertos |
| 5 | **Indicadores ×4** | ✅ | `PESO_INDICADORES` en `vulnminer/features.py`, aplicado en el preprocesador (y por tanto en la CLI). `scripts/entrenar.py` vuelve a comparar los pesos 1, 2, 4 y 8 en cada entrenamiento; el 4 sigue siendo el mejor |
| 6 | *(Opcional)* Restringir el signo de los indicadores | ❌ No se hizo | Documentado como limitación: `cripto_fuerte` sigue con coeficiente ligeramente positivo |
| 7 | *(Opcional)* Dependencias contra OSV/NVD | ❌ No se hizo | Documentado como limitación y mejora propuesta (A03 sigue sin aciertos) |
| 8 | **Proyecto de microservicios de prueba** | ✅ | `ejemplos/proyecto-prueba/` con `api-gateway` (Express), `user-service` (NestJS), `product-service` (Spring Boot), `order-service` (FastAPI), OpenAPI y `docker-compose.yml`; 23 vulnerabilidades sembradas en 10 categorías OWASP 2025 y 7 de API 2023. Escrito después de fijar el modelo y sin usarse para ajustarlo |
| 9 | **Prueba funcional documentada** | ✅ | `scripts/prueba_funcional.py`, sección 8 de `notebooks/05_assess.ipynb`, reportes en `reports/prueba_funcional/` |
| 10 | **Informe técnico** | ✅ | `docs/informe_tecnico.md`, con respuesta a la pregunta orientadora |
| 11 | **Ensayo de la demostración** | ✅ | `docs/guia_demostracion.md`; `vulnminer scan` probado sobre el proyecto de prueba y sobre un proyecto NestJS externo |
| 12 | **Subir los cambios** al repositorio remoto | ⏳ Commits hechos, falta el push | Cinco commits en `main` local; el `git push` lo hace el equipo |

## 3. Lo que falta

| Tarea | Detalle |
|---|---|
| Push | `git push origin main`. Los commits del laboratorio ya están hechos. Si la Tarea 1 se entrega con el enlace del repositorio, apuntar al commit `90e401f` |
| Ensayo con el HTML | Abrir `reports/prueba_funcional/reporte_vulnminer.html` en el navegador antes de la clase y repasar las preguntas probables de `docs/guia_demostracion.md` |
| Opcionales | Signo de los indicadores y consulta a OSV/NVD, si queda tiempo antes del viernes 4 |

---

## 4. Limitaciones conocidas (para el informe y la demostración)

- **Estilo de las plantillas.** El modelo reconoce bien las formas de escribir cada vulnerabilidad que aparecen en las plantillas, no toda la variedad del código real.
- **Modismos de Benchmark.** Los coeficientes más grandes de la detección siguen siendo términos de Benchmark (`bar const`, `keyA`), que no aparecen en microservicios.
- **Suma lineal de evidencias.** Un control presente puede compensar una debilidad sin relación con él (en la prueba funcional, una comprobación de rol ocultó una inyección de comandos).
- **Sesgo "endpoint con parámetro = vulnerable"** en controladores de Spring: reducido, pero aún produce falsos positivos (todos quedan como pendientes de revisión).
- **Lo que falta en el código no se ve.** BOLA, BFLA y asignación masiva se distinguen por el control ausente; por eso se marcan para revisión manual.
- **Dependencias.** La vulnerabilidad de una versión concreta no se deduce del texto (A03 sin aciertos).
- **Indicadores sin contexto.** `validacion_entrada` cuenta cualquier saneamiento sin saber qué protege, `registro_sensible` solo reconoce `password` y `cripto_fuerte` quedó con un coeficiente de signo contrario.
- **OpenAPI completo.** Las definiciones se analizan como un único fragmento; una operación insegura queda diluida.

---

## 5. Comandos útiles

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
python scripts/prueba_funcional.py

# usar la herramienta
vulnminer info
vulnminer scan ejemplos\proyecto-prueba --standards owasp2025,api2023 --format json,html --output ./reportes
```
