# Microservicios

Aquí van `auth-service`, `productos-service` y `pedidos-service` (FastAPI). Cada uno en su carpeta, con `requirements.txt`, `requirements.lock`, `Dockerfile` y sus pruebas unitarias en `tests/`.

## Cómo escribirlos para que VulnMiner los analice bien

El modelo se entrenó con servicios FastAPI escritos con `APIRouter`. La calibración (servicios de referencia en `tests/vulnminer/proyectos/limpio`) dejó estas reglas:

- **Los endpoints van en routers** (`app/routers/*.py` con `router = APIRouter()` y `@router.get(...)`), y `app/main.py` solo crea la app y los incluye. Con `@app.get(...)` el modelo no reconoce los endpoints: deja pasar `pickle.loads` y `shell=True` sin reportarlos.
- **El login devuelve un modelo de Pydantic**, no un dict literal: `return Token(access_token=...)` con `class Token(BaseModel)`. Escrito como `{"access_token": ..., "token_type": "bearer"}`, el modelo lo marca como credencial literal (CWE-798, Alta).
- **Los cuerpos de las peticiones se reciben con modelos de Pydantic y campos explícitos** (`Field(ge=..., le=...)`), nunca con `request.json()` copiado campo por campo con `setattr` (CWE-915).
- **Ningún secreto en el código**: `JWT_SECRET = os.environ["JWT_SECRET"]`.
- Las versiones de `requirements.txt` salen como advertencia (CWE-1104) y no bloquean: la política explica por qué.

Antes de abrir un PR se puede revisar en local:

```bash
git diff --name-only --diff-filter=ACMR dev...HEAD > cambios.txt
vulnminer scan . --changed-files cambios.txt --policy security/politica.yml --output reportes
echo $?    # 0 = aprobado, 1 = bloqueado, 2 = error
```

Al escribir los servicios apareció un falso positivo más: el modelo marca `bcrypt.hashpw` como hash débil (CWE-328, Alta, 0.62). `auth-service` usa `hashlib.scrypt`, también recomendado por OWASP para contraseñas.

Cómo correrlos, probarlos y qué controla cada etapa: [`docs/microservicios_y_pruebas.md`](../docs/microservicios_y_pruebas.md).
