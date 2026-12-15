# Microservicios y pruebas

## Servicios

| Servicio | Puerto local | Endpoints | Control que se prueba |
|---|---|---|---|
| `auth-service` | 8001 | `POST /auth/registro`, `POST /auth/login`, `GET /auth/me` | Contraseñas con scrypt y sal, JWT firmado con un secreto del entorno, expiración de 30 minutos |
| `productos-service` | 8002 | `GET /productos` (paginado y con filtro `precio_min`/`precio_max`), `GET /productos/{id}`, `POST`, `PUT`, `DELETE` | Escritura solo para admin (BFLA), validación de entrada, máximo 100 por página |
| `pedidos-service` | 8003 | `POST /pedidos`, `GET /pedidos`, `GET /pedidos/{id}` | Cada usuario solo ve sus pedidos (BOLA), precio tomado del catálogo |

Todos tienen además `GET /health` y la documentación interactiva en `/docs`.

### Cómo se comunican

1. `auth-service` firma el token con `JWT_SECRET`. Los otros dos comparten ese secreto y validan el token sin llamar a `auth-service`.
2. Al crear un pedido, `pedidos-service` llama por HTTP a `productos-service` (`URL_PRODUCTOS`) y calcula el total con ese precio. El cliente no puede enviar el precio. Si el catálogo no responde, devuelve 503.

Los datos se guardan en memoria: al reiniciar los contenedores se pierden.

## Correr en local

Se necesitan Docker y Python 3.12. `JWT_SECRET` y `ADMIN_CONTRASENA` salen del entorno y nunca se escriben en el repo.

PowerShell:

```powershell
$env:JWT_SECRET = python -c "import secrets; print(secrets.token_hex(32))"
$env:ADMIN_CONTRASENA = python -c "import secrets; print(secrets.token_hex(16))"
docker compose up -d --build --wait
```

Bash:

```bash
export JWT_SECRET=$(openssl rand -hex 32) ADMIN_CONTRASENA=$(openssl rand -hex 16)
docker compose up -d --build --wait
```

El administrador es el usuario `admin` con la contraseña de `ADMIN_CONTRASENA`. Para detener todo: `docker compose down -v`.

## Dependencias

`requirements.txt` lista las dependencias directas. Las imágenes y el pipeline instalan desde `requirements.lock`, que fija también las indirectas con su hash (`--require-hashes --only-binary :all:`). Si cambias un `requirements.txt`, regenera su lock con Python 3.12 en Linux, desde la carpeta que lo contiene:

```bash
docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh -c "pip install -q pip-tools && pip-compile --generate-hashes --strip-extras --no-emit-index-url --output-file=requirements.lock requirements.txt"
```

## Pruebas

Las unitarias no necesitan Docker:

```bash
pip install -r services/productos-service/requirements.txt pytest==9.2.0 httpx==0.29.0
pytest services/productos-service/tests      # igual con auth-service y pedidos-service
```

Se corre un servicio a la vez: los tres paquetes se llaman `app`.

Las demás van contra el compose levantado, en la misma terminal (leen las dos variables):

```bash
pip install -r tests/requirements.txt
pytest tests/integracion tests/funcionales tests/api tests/auth
```

| Tipo | Carpeta | Qué comprueba |
|---|---|---|
| Unitarias | `services/*/tests` | Cada servicio solo; en pedidos el catálogo está simulado |
| Integración | `tests/integracion` | El token de auth vale en los otros dos y pedidos consulta a productos |
| Funcionales | `tests/funcionales` | Flujo de compra y cambios de catálogo de principio a fin |
| API | `tests/api` | Rutas publicadas, códigos 404, 409 y 422, paginación |
| Autenticación y autorización | `tests/auth` | 401 sin token, con firma falsa o vencido; 403 en endpoints de admin; BOLA |

## Qué controla cada etapa

| Job de `pipeline-pr.yml` | dev | test | main | Qué detiene |
|---|---|---|---|---|
| `compilacion` | ✓ | ✓ | ✓ | Una imagen que no se construye |
| `pruebas-unitarias` | ✓ | ✓ | ✓ | Una regla rota dentro de un servicio |
| `pruebas-integracion` | ✓ | ✓ | ✓ | Servicios que dejan de entenderse entre sí |
| `pruebas-sistema` | – | ✓ | ✓ | Flujos, contrato de la API y controles de acceso rotos |
| `devsecops-gate` | ✓ | ✓ | ✓ | Falla si cualquier job anterior falló o se canceló |

El Gate es el único check obligatorio porque GitHub da por bueno un job omitido (como `pruebas-sistema` en los PR hacia `dev`).

### BOLA y BFLA

- **BOLA** (API1:2023): un usuario pide el objeto de otro cambiando el id. Prueba: Luis pide el pedido de Ana y recibe 404, igual que si no existiera.
- **BFLA** (API5:2023): un usuario usa una función de otro rol. Prueba: un cliente intenta crear, cambiar o borrar productos y recibe 403.

El modelo no detecta un control que falta si no hay una señal en el código, por eso estas pruebas existen además de VulnMiner.
