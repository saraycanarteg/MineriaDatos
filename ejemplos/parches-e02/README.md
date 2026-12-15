# Parches vulnerables para E02 y E10

Código FastAPI vulnerable a propósito para demostrar que el pipeline bloquea un PR. Esta carpeta está excluida del escaneo (`excluir: ["ejemplos/"]` en `security/politica.yml`), así que no afecta a `main`.

Cada archivo es un router **nuevo** que se copia en `services/pedidos-service/app/routers/`. Tiene que ir en un archivo propio, no al final de un router existente: el modelo analiza cada función junto con la cabecera del archivo (imports, variables globales), y con una cabecera larga la misma línea vulnerable pierde confianza. Por ejemplo, `pickle.loads` da 0.89 en su propio archivo y 0.49 (no se reporta) al final del router de pedidos.

Resultados medidos con el modelo actual sobre los servicios de referencia de `tests/vulnminer/proyectos/limpio` (los verifica `pytest tests/vulnminer`):

| Archivo | Vulnerabilidad | Categoría | Severidad | Confianza | Código |
|---|---|---|---|---|---|
| `reportes_pickle.py` | `pickle.loads` sobre el cuerpo de la petición | A08:2025 · CWE-502 | Crítica | 0.89 | 1 |
| `facturas_comando.py` | `subprocess.run(..., shell=True)` con parámetros del usuario | A05:2025 · CWE-78 | Crítica | 0.90 | 1 |
| `pedidos_asignacion.py` | `setattr` con todos los campos del JSON (asignación masiva) | A08:2025 · API3:2023 · CWE-915 | Alta | 0.88 | 1 |
| `seguridad_jwt.py` | `jwt.decode` con `verify_signature: False` | A04:2025 · API2:2023 · CWE-347 | Crítica | 0.61 | 1 (cerca del umbral de 0.55; no usar en la demo) |
| `reportes_pickle_corregido.py` | Corrección de `reportes_pickle.py` para E10 | — | — | — | 0 |

Para la demo en vivo conviene `reportes_pickle.py`: la confianza es alta, la categoría es clara y la corrección cambia solo dos líneas.

## E02: PR bloqueado

```bash
git switch -c feature/importar-pedidos dev
cp ejemplos/parches-e02/reportes_pickle.py services/pedidos-service/app/routers/reportes_pickle.py
# registrar el router en app/main.py: app.include_router(reportes_pickle.router)
git add services/pedidos-service
git commit -m "Importación de pedidos"
git push -u origin feature/importar-pedidos      # abrir el PR hacia dev
```

Para probar en local antes de abrir el PR:

```bash
git diff --name-only --diff-filter=ACMR dev...HEAD > cambios.txt
vulnminer scan . --changed-files cambios.txt --policy security/politica.yml --output reportes
echo $?    # 1
```

## E10: corrección en el mismo PR

Reemplazar el archivo por la versión corregida (JSON validado con Pydantic en lugar de `pickle`) y hacer push a la misma rama. El pipeline vuelve a correr (`synchronize`) y pasa:

```bash
cp ejemplos/parches-e02/reportes_pickle_corregido.py services/pedidos-service/app/routers/reportes_pickle.py
git commit -am "Importación con JSON validado en lugar de pickle"
git push
```
