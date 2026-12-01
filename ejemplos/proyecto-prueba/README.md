# Tienda demo: proyecto de prueba de VulnMiner

Proyecto pequeño de microservicios usado para la prueba funcional de la
herramienta (fase Assess, notebook `05_assess.ipynb`, sección 8). Se escribió
después de entrenar el modelo y **no forma parte del dataset**: ningún archivo
de esta carpeta se usó para entrenar, validar ni ajustar umbrales.

| Servicio | Tecnología | Contenido |
|---|---|---|
| `api-gateway/` | Express (JavaScript) | punto de entrada, autenticación JWT, vista previa de enlaces, `openapi.json` |
| `user-service/` | NestJS (TypeScript) | registro, login y gestión de usuarios |
| `product-service/` | Spring Boot (Java) | catálogo, búsqueda e imágenes de productos |
| `order-service/` | FastAPI (Python) | pedidos, reportes y cobros |
| `openapi/` | OpenAPI 3 (YAML) | definición del API de pedidos |
| `docker-compose.yml` | Docker Compose | orquestación de los servicios y sus bases de datos |

El código contiene vulnerabilidades sembradas a propósito junto con código
correcto. La lista de referencia (archivo, línea, CWE y categorías OWASP) está
fuera de esta carpeta, en `reports/prueba_funcional/vulnerabilidades_sembradas.csv`,
para que la herramienta no pueda leerla al analizar el proyecto.

Análisis:

```bash
vulnminer scan ejemplos/proyecto-prueba --output reports/prueba_funcional --format json,html
```

**No desplegar**: el código es inseguro a propósito.
