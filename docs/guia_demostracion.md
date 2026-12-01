# Guía de la demostración funcional

Pasos para analizar en clase el proyecto de microservicios que entregue el
docente. La demostración usa el modelo ya entrenado (`models/modelo.joblib`):
no se vuelve a entrenar nada.

## 1. Preparación (antes de la clase)

```bash
cd MineriaDatos
python -m venv .venv
.venv\Scripts\activate            # Linux o macOS: source .venv/bin/activate
pip install -r requirements.txt
pip install -e .                  # instala el comando vulnminer
vulnminer info                    # comprueba que el modelo carga
```

`vulnminer info` debe mostrar los dos clasificadores (detección y tipificación),
la fecha de entrenamiento, los umbrales, los tipos de archivo soportados y las
20 categorías OWASP con su estado (evaluada / no evaluada y por qué).

Ensayo recomendado sobre el proyecto de prueba del repositorio:

```bash
vulnminer scan ejemplos/proyecto-prueba --output reportes-ensayo
```

Debe identificar 4 microservicios más la configuración de la raíz y terminar
en pocos segundos.

## 2. Ejecución sobre el proyecto del docente

Desde la raíz del proyecto entregado, con el entorno virtual activado:

```bash
cd proyecto-microservicios
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

Opciones útiles durante la demostración:

| Opción | Uso |
|---|---|
| `--max-console 0` | mostrar todos los hallazgos en consola (por defecto, los 20 primeros) |
| `--standards owasp2025` | filtrar por un solo estándar |
| `--threshold 0.6` | ser más estricto si el proyecto produce demasiados hallazgos |
| `--include-tests` | incluir también el código de pruebas |

## 3. Qué mostrar

1. **Consola**: microservicios descubiertos con su tecnología (NestJS, Spring
   Boot, FastAPI...), archivos analizados, hallazgos por severidad y por estado,
   y el detalle de los primeros hallazgos (archivo, línea, categorías OWASP de
   ambos estándares, CWE, evidencia, confianza, severidad, estado).
2. **Reporte HTML** (`reportes/analisis.html`): resumen, tabla por
   microservicio, tablas de las 20 categorías con su número de hallazgos y su
   estado de evaluación, y cada hallazgo con contexto de código, patrones que
   activaron la predicción, justificación de la severidad y recomendación.
3. **Reporte JSON** (`reportes/analisis.json`): la misma información para
   procesarla con otras herramientas.
4. **Evidencia de cobertura**: en la tabla de categorías del HTML, señalar las
   categorías de OWASP Top 10:2025 (mínimo 5) y de API Security Top 10:2023
   (mínimo 4) con hallazgos clasificados.

## 4. Cómo interpretar los resultados

- **Requiere verificación**: el modelo está seguro del tipo de debilidad. En la
  prueba funcional, 10 de 11 hallazgos con este estado fueron vulnerabilidades
  reales.
- **Pendiente de revisión**: el modelo cree que hay un problema, pero no sabe
  de qué tipo; muestra el CWE más probable como sugerencia. Aquí se concentran
  la mayoría de los falsos positivos (9 de 10 en la prueba funcional).
- **Revisión manual**: BOLA, BFLA, asignación masiva y consumo de recursos
  dependen de la lógica de negocio, así que siempre se marcan para revisión,
  como pide el enunciado.
- La herramienta **no confirma** vulnerabilidades: clasifica patrones
  potencialmente inseguros. Las categorías no evaluadas se declaran en
  `vulnminer info` y en el reporte.

## 5. Preguntas probables

- **¿Dónde está el modelo?** El componente central es un clasificador
  entrenado (fase Model, `notebooks/04_model.ipynb`). Las expresiones regulares
  solo calculan indicadores de entrada al modelo; no deciden la categoría.
- **¿Por qué esta línea?** La línea de evidencia es la que más contribuye a la
  predicción según los coeficientes del clasificador lineal, priorizando las
  líneas propias del método frente a la cabecera.
- **¿Qué pasa con un lenguaje no soportado?** Go, Kotlin, C#, Ruby y PHP se
  listan como no soportados; no se clasifican.
- **¿Qué tan fiable es?** En la partición de prueba y en la prueba funcional
  (sección 8 de `notebooks/05_assess.ipynb`), con sus limitaciones
  documentadas en `docs/informe_tecnico.md`.
