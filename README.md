# VulnMiner · Pipeline DevSecOps

Proyecto Integrador del Parcial II de Desarrollo de Software Seguro, Universidad de las Fuerzas Armadas ESPE.

Integra **VulnMiner**, el modelo de minería de datos del Parcial I que clasifica vulnerabilidades según OWASP Top 10:2025 y OWASP API Security Top 10:2023, en un pipeline de GitHub Actions que protege el flujo `feature/*` → `dev` → `test` → `main` de tres microservicios FastAPI. Un pull request solo se integra si pasa todos los controles de seguridad, y cada bloqueo se notifica por Telegram.

| Integrante | Frente |
|---|---|
| Saray | Modelo VulnMiner, política de bloqueo y configuración del repositorio |
| Doménica | Microservicios y pruebas |
| Danny | Workflows, protección de ramas, Telegram y documentación |

## Contenido

- [Estructura del repositorio](#estructura-del-repositorio)
- [Flujo de ramas](#flujo-de-ramas)
- [Pipeline](#pipeline)
- [Arquitectura](#arquitectura)
- [El modelo en el pipeline](#el-modelo-en-el-pipeline)
- [Configuración del repositorio](#configuración-del-repositorio)
- [Ejecución en local](#ejecución-en-local)
- [Notificaciones por Telegram](#notificaciones-por-telegram)
- [Escenarios](#escenarios)
- [Parcial I: el modelo VulnMiner](#parcial-i-el-modelo-vulnminer)

## Estructura del repositorio

```
.github/
  workflows/pipeline-pr.yml          controles en cada PR y DevSecOps Gate
  workflows/notificar-telegram.yml   alerta de Telegram cuando el pipeline falla (workflow_run)
  workflows/release-main.yml         etiqueta y release de cada versión estable en main
  rulesets/proteccion-ramas.json     ruleset de dev, test y main, listo para importar
  CODEOWNERS                         dueños de los workflows, el modelo y la política
  pull_request_template.md
services/                            auth-service, productos-service y pedidos-service (FastAPI)
tests/                               pruebas de integración, funcionales, de API y de autenticación
security/politica.yml                qué hallazgos de VulnMiner bloquean el merge
security/excepciones.yml             falsos positivos aceptados, con justificación
vulnminer/                           la CLI del modelo, con el modo CI
models/modelo.joblib, modelo.sha256  modelo entrenado y su huella para verificar la integridad
scripts/ci/notificar_telegram.py     arma y envía la alerta de Telegram
docs/evidencias/                     evidencias de los escenarios E01 a E12
docker-compose.yml                   los tres servicios con healthchecks
```

## Flujo de ramas

```mermaid
flowchart LR
  F["feature/*"] -- PR --> D[dev]
  D -- PR de promoción --> T[test]
  T -- PR de promoción --> M[main]
  M -- push --> R["Release v1.0.N"]
```

| Origen → destino | Permitido |
|---|---|
| `feature/*` → `dev` | Sí |
| `dev` → `test` | Sí |
| `test` → `main` | Sí |
| Cualquier otro (por ejemplo `feature/*` → `main` o `dev` → `main`) | No: falla **Validación de ramas** |
| Push directo a `dev`, `test` o `main` | No: lo rechaza el ruleset |

GitHub no permite restringir la rama de origen de un PR. Por eso la valida el job `validar-ramas`, y el ruleset lo vuelve obligatorio al exigir el check **DevSecOps Gate**. Las promociones se integran solo con *merge commit*, para que `dev`, `test` y `main` no diverjan.

## Pipeline

`pipeline-pr.yml` corre en cada PR hacia `dev`, `test` o `main`, y de nuevo con cada commit nuevo en el PR. Los controles de `test` y `main` se activan según la rama destino.

| Control | Job | dev | test | main |
|---|---|:-:|:-:|:-:|
| Validación de ramas | `validar-ramas` | ✓ | ✓ | ✓ |
| Compilación de los 3 servicios | `compilacion` | ✓ | ✓ | ✓ |
| Modelo de minería de datos sobre el `git diff` | `analisis-vulnminer` | ✓ | ✓ | ✓ |
| Pruebas unitarias | `pruebas-unitarias` | ✓ | ✓ | ✓ |
| Pruebas de integración con docker compose | `pruebas-integracion` | ✓ | ✓ | ✓ |
| Pruebas funcionales, de API y de autenticación | `pruebas-sistema` | – | ✓ | ✓ |
| Validación final: escaneo completo e integridad del modelo | `validacion-final` | – | – | ✓ |
| Reporte de seguridad (JSON y HTML) | artefacto `reporte-seguridad` | ✓ | ✓ | ✓ |
| Notificación de bloqueos | `notificar-telegram.yml` | ✓ | ✓ | ✓ |
| Registro de versión estable | `release-main.yml` | – | – | ✓ |

**DevSecOps Gate.** Es el único check obligatorio del ruleset. Corre siempre (`if: always()`) y falla si cualquier otro job falló o se canceló. Hace falta porque GitHub cuenta como éxito un job omitido aunque sea obligatorio: sin el Gate, un control que no llegó a correr dejaría pasar el merge.

**Códigos de salida de VulnMiner.**
- `0`: sin hallazgos bloqueantes.
- `1`: hay hallazgos bloqueantes y el merge se bloquea.
- `2`: el análisis no se completó (por ejemplo, la huella del modelo no coincide) y se bloquea de forma preventiva.

Bloquean los hallazgos en estado «Requiere verificación» con severidad Crítica o Alta y confianza de al menos 0.55. Los detalles están en `security/politica.yml`.

## Arquitectura

```mermaid
flowchart TB
  DEV["Desarrollador<br/>feature/*"] -- "git push + PR" --> GH

  subgraph GH["GitHub · saraycanarteg/MineriaDatos"]
    direction TB
    RS["Ruleset dev · test · main<br/>sin push directo, 1 aprobación, CODEOWNERS,<br/>DevSecOps Gate obligatorio, solo merge commit"]
    subgraph PIPE["pipeline-pr.yml (código del PR, permisos de solo lectura)"]
      direction TB
      VR["Validación de ramas"] --> VM["Modelo de minería de datos<br/>VulnMiner sobre el git diff"]
      VR --> CO["Compilación"] --> PU["Pruebas unitarias"] --> PI["Pruebas de integración<br/>docker compose"]
      PI --> PS["Funcionales, API y auth<br/>(test y main)"]
      VM --> PS
      PS --> VF["Validación final<br/>(solo main)"]
      VM & PS & VF --> GATE{"DevSecOps Gate"}
    end
    TG["notificar-telegram.yml<br/>(workflow_run, código de main,<br/>environment telegram)"]
    REL["release-main.yml<br/>etiqueta v1.0.N"]
  end

  subgraph VMI["VulnMiner (vulnminer/, models/)"]
    direction LR
    HASH["SHA-256 de<br/>modelo.sha256"] --> MOD["SVM lineales calibradas<br/>detección + CWE"] --> MAP["CWE → OWASP 2025<br/>y API 2023"] --> POL["security/politica.yml<br/>código 0 / 1 / 2"]
  end
  VM -. usa .-> VMI
  VM -- "artefacto reporte-seguridad (JSON y HTML)" --> TG

  subgraph SVC["Microservicios FastAPI (services/)"]
    direction LR
    AUTH["auth-service<br/>registro, login JWT"] ~~~ PROD["productos-service<br/>catálogo, escritura admin"]
    PED["pedidos-service<br/>pedidos del dueño"] -- "HTTP: precio del producto" --> PROD
  end
  CO -. construye .-> SVC

  GATE -- "falla" --> BLOQ["Merge bloqueado"]
  GATE -- "pasa" --> OK["Merge habilitado"]
  RS -. exige .-> GATE
  BLOQ -. "workflow_run" .-> TG --> TEL["Grupo de Telegram<br/>VulnMiner Alertas"]
  OK -- "promoción test → main" --> REL
```

Tres piezas se encuentran en cada pull request:

- **Los microservicios** (`services/`): tres servicios FastAPI con datos en memoria, levantados con `docker-compose.yml`. `pedidos-service` consulta el precio en `productos-service` por HTTP, y los tres validan el mismo JWT, firmado con un `JWT_SECRET` que viene del entorno.
- **El pipeline** (`.github/workflows/`): `pipeline-pr.yml` corre con el código del PR y solo permisos de lectura. El **DevSecOps Gate** resume todos sus jobs y es el único check que exige el ruleset. La notificación va en otro workflow que corre con el código de `main`, así que un PR no puede leer el token de Telegram ni cambiar el resultado del bloqueo.
- **El modelo** (`vulnminer/`, `models/`): la CLI del Parcial I con el modo CI. Antes de cargar el `.joblib` verifica su SHA-256, analiza los archivos del diff, clasifica cada hallazgo en OWASP y la política decide si bloquea.

## El modelo en el pipeline

**Cómo se construyó (SEMMA, Parcial I).** El dataset tiene 2383 fragmentos (1197 vulnerables y 1186 seguros) de OWASP Benchmark Java y Python y de casos controlados del equipo con estilo de microservicio (riesgos de API, autenticación, configuración y dependencias). Cada fragmento se representa con TF-IDF de unigramas y bigramas (5000 términos) y 63 indicadores de seguridad ponderados. Dos SVM lineales calibradas hacen el trabajo: una decide si el fragmento es vulnerable y la otra predice el CWE. En la partición de prueba, la detección logra **F1 0.846 y AUC-ROC 0.929**, y el CWE se acierta en el 90 % de los fragmentos. El detalle está en `docs/informe_tecnico.md` y en los notebooks `01` a `05`.

**De CWE a OWASP.** El modelo no predice la categoría OWASP directamente: predice el CWE, y la tabla `data/mapeo_cwe_owasp.csv` lo traduce a OWASP Top 10:2025 y a API Security Top 10:2023 (por ejemplo, CWE-502 → A08:2025, y CWE-639 → A01:2025 y API1:2023). Si la confianza en el CWE no alcanza el umbral, el hallazgo queda **«Pendiente de revisión»** con un CWE sugerido.

**Qué bloquea** (`security/politica.yml`, decisión D4 del plan):

| Hallazgo | Efecto |
|---|---|
| «Requiere verificación», severidad Crítica o Alta y confianza de al menos 0.55 | **Bloquea** (`bloqueante: true`) |
| «Pendiente de revisión», o CWE-1104 en `requirements.txt` | Advertencia: se reporta y no bloquea |
| Coincide con `security/excepciones.yml` (archivo, CWE y justificación) | Advertencia; la excepción la aprueba CODEOWNERS |
| En `ejemplos/`, `vulnminer/`, `scripts/`, `notebooks/`, `data/`, `tests/` o `.github/` | No se analiza |

**Códigos de salida.**

| Código | `resultado.estado` | Cuándo | Efecto en el pipeline |
|---|---|---|---|
| 0 | `APROBADO` | Ningún hallazgo bloqueante | El job pasa |
| 1 | `RECHAZADO` | Al menos un hallazgo bloqueante | El job falla y el Gate bloquea el merge |
| 2 | `ERROR` | El modelo no coincide con su SHA-256, no carga, la política no es válida o falla cualquier otra cosa | Bloqueo preventivo: un error nunca aprueba |

**Reporte JSON** (`analisis.json`, artefacto `reporte-seguridad`). Los bloques van en este orden:
- `herramienta`: versión de VulnMiner, algoritmos, umbrales y `sha256` del modelo.
- `resultado`: `estado`, `codigo_salida`, `bloqueantes`, `advertencias`, `exceptuados`, `motivo` y la política aplicada.
- `contexto`: `modo` (diff o completo), `commit`, `pull_request`, `autor`, `rama_origen`, `rama_destino`, `repositorio`, `url_run` y `archivos_cambiados`.
- `proyecto`, `resumen`, `microservicios` y `categorias`: qué se analizó y los conteos por severidad, estado y categoría.
- `hallazgos`: uno por problema, con:
  - ubicación: `servicio`, `ruta_en_proyecto` y `linea`;
  - clasificación: `owasp2025`, `api2023` y `cwe` (o `cwe_sugerido`);
  - evaluación: `severidad`, `confianza`, `descripcion`, `recomendacion` y `estado`;
  - decisión de la política: `bloqueante`, `advertencia` y `excepcion`.

**Calibración con el código real.** El escaneo completo de los tres servicios, las pruebas y el compose con esta política da **APROBADO (código 0)**, con 9 advertencias «Pendiente de revisión» y ningún bloqueante. Los parches de `ejemplos/parches-e02/` dan código 1 (`pickle.loads`: Crítica, A08:2025, confianza 0.89). Lo comprueba `pytest tests/vulnminer`, que el job del modelo corre en cada PR.

## Configuración del repositorio

Lo hace la persona administradora del repositorio, una sola vez.

1. **Activar GitHub Actions:** *Settings → Actions → General → Allow all actions and reusable workflows*. En *Workflow permissions*, dejar **Read repository contents**: cada workflow pide solo los permisos que necesita.
2. **Environment de Telegram:**
   - En *Settings → Environments → New environment*, crear `telegram`.
   - En *Deployment branches and tags*, elegir *Selected branches and tags* y agregar `main`.
   - Agregar los secretos `TELEGRAM_BOT_TOKEN` (token del bot, de @BotFather) y `TELEGRAM_CHAT_ID` (id del grupo, el número negativo que devuelve `getUpdates`).
   - El código de un PR nunca puede leer estos secretos.
3. **Ruleset de protección de ramas:**
   - Después de que **DevSecOps Gate** haya corrido al menos una vez, ir a *Settings → Rules → Rulesets → New ruleset → Import a ruleset* y subir `.github/rulesets/proteccion-ramas.json`.
   - El ruleset protege `dev`, `test` y `main` así:
     - sin borrado ni force push;
     - solo por PR, con una aprobación;
     - la aprobación se descarta con cada commit nuevo;
     - revisión obligatoria de CODEOWNERS;
     - **DevSecOps Gate** obligatorio;
     - solo merge commit;
     - sin lista de bypass, así que nadie salta los controles, ni la dueña del repositorio.
4. **CODEOWNERS:** `.github/`, `vulnminer/`, `models/`, `security/`, `pyproject.toml` y `scripts/ci/` tienen dos dueños. GitHub no deja que el autor de un PR lo apruebe, así que siempre revisa la otra persona.

## Ejecución en local

Requisitos: Python 3.12, Docker con Docker Compose y git.

**Microservicios y pruebas:**

```bash
export JWT_SECRET=$(openssl rand -hex 32) ADMIN_CONTRASENA=$(openssl rand -hex 16)
docker compose up -d --build --wait
```

Cómo correr cada tipo de prueba y qué controla cada etapa: `docs/microservicios_y_pruebas.md`.

**VulnMiner en modo CI** (lo mismo que hace el pipeline):

```bash
pip install -e .
git diff --name-only --diff-filter=ACMR origin/dev...HEAD > cambios.txt
vulnminer scan . --changed-files cambios.txt --policy security/politica.yml --format json,html --output reportes
echo $?    # 0 aprobado, 1 bloqueado, 2 error
```

**Alerta de Telegram sin enviarla:**

```bash
python scripts/ci/notificar_telegram.py reportes --dry-run
```

## Notificaciones por Telegram

Cuando el Pipeline DevSecOps falla, `notificar-telegram.yml` se dispara con `workflow_run`. Descarga el reporte de VulnMiner del run, consulta qué jobs fallaron y envía al grupo **VulnMiner Alertas** el repositorio, el desarrollador, el PR con sus ramas, el commit, el motivo, los microservicios afectados, las vulnerabilidades bloqueantes (severidad, OWASP, CWE, archivo y línea) y el enlace al run.

Por qué va en un workflow aparte:
- Corre con la versión de `main`, así que un PR no puede modificarlo.
- Los secretos del environment `telegram` solo están disponibles desde `main`, así que el código de un PR nunca ve el token.
- El bloqueo ya ocurrió antes, así que si Telegram falla, el resultado del PR no cambia. El script deja un `::warning::` y termina sin error (E12).

El reporte viene de un PR, así que el script lo trata como datos no confiables: escapa el HTML, no envía fragmentos de código y nunca imprime el token.

## Escenarios

| ID | Escenario | Resultado esperado | Evidencia |
|---|---|---|---|
| E01 | `feature` → `dev` sin hallazgos | Gate en verde, merge habilitado | [E01](docs/evidencias/E01.md) |
| E02 | `feature` → `dev` con vulnerabilidad | Bloqueado y alerta en Telegram | [E02](docs/evidencias/E02.md) |
| E03 | `feature` → `test` | Bloqueado por Validación de ramas | [E03](docs/evidencias/E03.md) |
| E04 | `feature` → `main` | Bloqueado por Validación de ramas | [E04](docs/evidencias/E04.md) |
| E05 | `dev` → `main` | Bloqueado por Validación de ramas | [E05](docs/evidencias/E05.md) |
| E06 | `dev` → `test` con controles exitosos | Promoción habilitada | [E06](docs/evidencias/E06.md) |
| E07 | `test` → `main` con controles exitosos | Merge habilitado y release creada | [E07](docs/evidencias/E07.md) |
| E08 | Fallo del modelo | Código 2, bloqueo preventivo | [E08](docs/evidencias/E08.md) |
| E09 | Fallo de pruebas | Bloqueado | [E09](docs/evidencias/E09.md) |
| E10 | Corrección con nuevo commit | El pipeline corre de nuevo y pasa | [E10](docs/evidencias/E10.md) |
| E11 | Push directo a rama protegida | Rechazado por el ruleset (GH013) | [E11](docs/evidencias/E11.md) |
| E12 | Fallo de Telegram | Advertencia en el log; el PR sigue bloqueado | [E12](docs/evidencias/E12.md) |

Cada archivo explica cómo reproducir el escenario y enlaza el PR, el run y las capturas. Las alertas recibidas están en [docs/evidencias/TELEGRAM.md](docs/evidencias/TELEGRAM.md).

---

# Parcial I: el modelo VulnMiner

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
