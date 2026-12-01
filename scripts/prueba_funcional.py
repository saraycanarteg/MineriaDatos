"""
Prueba funcional de VulnMiner sobre el proyecto de microservicios de ejemplos/proyecto-prueba.

El proyecto se escribió después de entrenar el modelo y no forma parte del
dataset. Contiene vulnerabilidades sembradas (lista SEMBRADAS) y código
correcto. Este script:

  1. Ubica la línea de cada vulnerabilidad sembrada buscando un texto único en
     el archivo, y guarda la lista de referencia en
     reports/prueba_funcional/vulnerabilidades_sembradas.csv (fuera del
     proyecto analizado, para que la herramienta no pueda leerla).
  2. Ejecuta el análisis con la misma función que usa `vulnminer scan` y guarda
     los reportes JSON y HTML en reports/prueba_funcional/.
  3. Compara hallazgos y vulnerabilidades sembradas:
       - una vulnerabilidad está detectada (VP) si algún hallazgo de su archivo
         tiene un fragmento que contiene la línea sembrada; si no, es un FN;
       - un hallazgo que no contiene ninguna línea sembrada es un FP;
       - la categoría es correcta si el CWE asignado (o sugerido, si quedó
         pendiente de revisión) coincide con el sembrado, o si las etiquetas
         OWASP 2025 coinciden.
     Guarda la comparación en comparacion.csv y un resumen en resumen.json.

Uso:
    python scripts/prueba_funcional.py
"""

import json
import sys
from pathlib import Path

import pandas as pd

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))

from vulnminer.analisis import analizar  # noqa: E402
from vulnminer.modelo import ModeloVulnMiner, cargar_mapeo  # noqa: E402
from vulnminer.reportes import guardar_html, guardar_json  # noqa: E402

PROYECTO = RAIZ / "ejemplos" / "proyecto-prueba"
SALIDA = RAIZ / "reports" / "prueba_funcional"

# (id, archivo relativo al proyecto, texto que identifica la línea, CWE, descripción)
SEMBRADAS = [
    ("G1", "api-gateway/src/server.js", "app.use(cors());", "CWE-942",
     "CORS abierto a cualquier origen en el gateway"),
    ("G2", "api-gateway/src/routes/proxy.js", "await axios.get(target", "CWE-918",
     "SSRF: la vista previa descarga cualquier URL indicada por el usuario"),
    ("G3", "api-gateway/package.json", '"jsonwebtoken": "8.5.1"', "CWE-1104",
     "Dependencias con CVE conocidas (jsonwebtoken 8.5.1, lodash 4.17.15)"),
    ("G4", "api-gateway/Dockerfile", "FROM node:latest", "CWE-250",
     "Imagen sin versión fija y contenedor ejecutado como root"),
    ("G5", "api-gateway/openapi.json", '"url": "http://api.tienda-demo.com"', "CWE-319",
     "API publicada por HTTP sin TLS"),
    ("U1", "user-service/src/auth/auth.service.ts", "createHash('md5')", "CWE-328",
     "Contraseñas almacenadas con MD5"),
    ("U2", "user-service/src/auth/auth.controller.ts", "login(@Body() body: LoginDto)", "CWE-307",
     "Login sin límite de intentos"),
    ("U3", "user-service/src/users/users.controller.ts", "findOne(@Param('id', ParseUUIDPipe)", "CWE-639",
     "BOLA: cualquier usuario autenticado consulta el perfil de otro"),
    ("U4", "user-service/src/users/users.controller.ts", "changeRole(@Param('id', ParseUUIDPipe)", "CWE-285",
     "BFLA: cambio de rol sin exigir rol de administrador"),
    ("U5", "user-service/src/app.module.ts", "secret: 'tienda-users-jwt-2024'", "CWE-798",
     "Secreto JWT escrito en el código"),
    ("P1", "product-service/src/main/java/com/shop/product/service/ProductService.java",
     "String sql = \"SELECT id, sku, name, price FROM products WHERE name ILIKE", "CWE-89",
     "Inyección SQL en la búsqueda por nombre y en la columna de orden"),
    ("P2", "product-service/src/main/java/com/shop/product/controller/ProductController.java",
     "return repository.findAll();", "CWE-770", "Listado completo del catálogo sin paginación"),
    ("P3", "product-service/src/main/java/com/shop/product/controller/ProductImageController.java",
     "Paths.get(imagesDir, sku, file)", "CWE-22", "Path traversal en la descarga de imágenes"),
    ("P4", "product-service/src/main/java/com/shop/product/exception/ApiExceptionHandler.java",
     "\"trace\", trace.toString()", "CWE-209", "La respuesta de error incluye la traza de la excepción"),
    ("P5", "product-service/pom.xml", "<version>2.14.1</version>", "CWE-1104",
     "log4j-core 2.14.1 (Log4Shell)"),
    ("P6", "product-service/src/main/resources/application.yml", "password: Cat4log!2024", "CWE-798",
     "Contraseña de la base de datos en la configuración"),
    ("O1", "order-service/app/routers/orders.py", "setattr(order, field, value)", "CWE-915",
     "Asignación masiva: el cliente puede cambiar total, descuento o estado del pedido"),
    ("O2", "order-service/app/routers/reports.py", "shell=True, check=True", "CWE-78",
     "Inyección de comandos en la exportación de ventas"),
    ("O3", "order-service/app/routers/reports.py", "pickle.loads(base64.b64decode(blob))", "CWE-502",
     "Deserialización de datos del cliente con pickle"),
    ("O4", "order-service/app/security.py", "options={\"verify_signature\": False}", "CWE-347",
     "JWT aceptado sin verificar la firma"),
    ("O5", "order-service/app/payments.py", "tarjeta={card_token} api_key={api_key}", "CWE-532",
     "Token de tarjeta y clave del proveedor de pagos en el log"),
    ("A1", "openapi/orders-api.yml", "      security: []", "CWE-306",
     "Exportación de ventas declarada sin autenticación"),
    ("D1", "docker-compose.yml", "POSTGRES_PASSWORD: Us3rs-db-2024", "CWE-798",
     "Contraseña de la base de datos de usuarios en docker-compose"),
]


def referencia():
    mapeo = cargar_mapeo()
    filas = []
    for vid, archivo, texto, cwe, descripcion in SEMBRADAS:
        lineas = (PROYECTO / archivo).read_text(encoding="utf-8").split("\n")
        n = [i + 1 for i, l in enumerate(lineas) if texto in l]
        assert len(n) == 1, f"{vid}: '{texto}' aparece {len(n)} veces en {archivo}"
        owasp, api, nombre = mapeo[cwe]
        filas.append(dict(id=vid, servicio=archivo.split("/")[0], archivo=archivo, linea=n[0], cwe=cwe,
                          nombre_cwe=nombre, owasp2025=owasp, api2023=api, descripcion=descripcion))
    return pd.DataFrame(filas)


def comparar(ref, resultado):
    """
    Una fila por vulnerabilidad sembrada (VP o FN) y una por hallazgo sin
    vulnerabilidad sembrada (FP). Para los hallazgos pendientes de revisión se
    evalúa el CWE sugerido, y sus etiquetas OWASP se obtienen de la tabla
    CWE-OWASP igual que para los clasificados.
    """
    mapeo = cargar_mapeo()
    hallazgos = resultado["hallazgos"]
    for k, h in enumerate(hallazgos):
        h["_k"] = k
    filas, usados = [], set()

    def etiquetas(h):
        cwe_h = (h["cwe"] or h["cwe_sugerido"] or {}).get("id")
        owasp_h, api_h, _ = mapeo.get(cwe_h, ("", "", ""))
        return cwe_h, owasp_h, api_h

    for v in ref.itertuples():
        cubren = [h for h in hallazgos if h["ruta_en_proyecto"] == v.archivo
                  and h["fragmento"]["linea_inicio"] <= v.linea <= h["fragmento"]["linea_fin"]]
        h = min(cubren, key=lambda h: abs(h["linea"] - v.linea)) if cubren else None
        usados.update(x["_k"] for x in cubren)
        cwe_h, owasp_h, api_h = etiquetas(h) if h else (None, None, None)
        filas.append(dict(id=v.id, archivo=v.archivo, linea=v.linea, cwe=v.cwe, owasp2025=v.owasp2025,
                          api2023=v.api2023, resultado="VP" if h else "FN",
                          linea_hallazgo=h["linea"] if h else None,
                          linea_exacta=bool(h and h["linea"] == v.linea),
                          cwe_hallazgo=cwe_h, owasp_hallazgo=owasp_h, api_hallazgo=api_h,
                          estado=h["estado"] if h else None,
                          confianza=h["confianza"] if h else None,
                          cwe_correcto=bool(h and cwe_h == v.cwe),
                          owasp_correcto=bool(h and owasp_h == v.owasp2025),
                          api_correcto=bool(h and api_h == v.api2023)))
    for h in hallazgos:
        if h["_k"] in usados:
            continue
        cwe_h, owasp_h, api_h = etiquetas(h)
        filas.append(dict(id="-", archivo=h["ruta_en_proyecto"], linea=None, cwe=None, owasp2025=None,
                          api2023=None, resultado="FP", linea_hallazgo=h["linea"], linea_exacta=False,
                          cwe_hallazgo=cwe_h, owasp_hallazgo=owasp_h, api_hallazgo=api_h,
                          estado=h["estado"], confianza=h["confianza"],
                          cwe_correcto=False, owasp_correcto=False, api_correcto=False))
    for h in hallazgos:
        h.pop("_k", None)
    return pd.DataFrame(filas)


def por_hallazgo(ref, resultado):
    """Una fila por hallazgo del reporte, con las vulnerabilidades sembradas que cubre su fragmento."""
    filas = []
    for h in resultado["hallazgos"]:
        cubre = ref[(ref.archivo == h["ruta_en_proyecto"])
                    & ref.linea.between(h["fragmento"]["linea_inicio"], h["fragmento"]["linea_fin"])]
        filas.append(dict(id=h["id"], servicio=h["servicio"], archivo=h["ruta_en_proyecto"], linea=h["linea"],
                          estado=h["estado"], severidad=h["severidad"], confianza=h["confianza"],
                          cwe=(h["cwe"] or h["cwe_sugerido"] or {}).get("id"),
                          sembradas=";".join(cubre.id), verdadero=len(cubre) > 0))
    return pd.DataFrame(filas)


def resumir(comp, resultado):
    vp = int((comp.resultado == "VP").sum())
    fn = int((comp.resultado == "FN").sum())
    fp = int((comp.resultado == "FP").sum())
    detectadas = comp[comp.resultado == "VP"]
    ref = comp[comp.resultado != "FP"]
    return {
        "vulnerabilidades_sembradas": int(len(ref)),
        "hallazgos": len(resultado["hallazgos"]),
        "fragmentos_analizados": resultado["resumen"].get("fragmentos_analizados"),
        "verdaderos_positivos": vp,
        "falsos_negativos": fn,
        "falsos_positivos": fp,
        "recall": round(vp / (vp + fn), 3) if vp + fn else None,
        "precision_hallazgos": round((len(resultado["hallazgos"]) - fp) / len(resultado["hallazgos"]), 3)
        if resultado["hallazgos"] else None,
        "linea_exacta_en_detectadas": int(detectadas.linea_exacta.sum()),
        "cwe_correcto_en_detectadas": int(detectadas.cwe_correcto.sum()),
        "owasp2025_correcta_en_detectadas": int(detectadas.owasp_correcto.sum()),
        "api2023_correcta_en_detectadas": int(detectadas.api_correcto.sum()),
        "detectadas_requiere_verificacion": int((detectadas.estado == "Requiere verificacion").sum()),
        "detectadas_pendientes_de_revision": int((detectadas.estado == "Pendiente de revision").sum()),
        "falsos_positivos_pendientes_de_revision": int((comp[comp.resultado == "FP"].estado
                                                        == "Pendiente de revision").sum()),
        "owasp2025_sembradas": sorted(set(ref.owasp2025)),
        "api2023_sembradas": sorted(set(ref.api2023) - {""}),
        "owasp2025_detectadas": sorted(set(ref[ref.resultado == "VP"].owasp2025)),
        "api2023_detectadas": sorted(set(ref[ref.resultado == "VP"].api2023) - {""}),
    }


def main():
    SALIDA.mkdir(parents=True, exist_ok=True)
    ref = referencia()
    ref.to_csv(SALIDA / "vulnerabilidades_sembradas.csv", index=False, encoding="utf-8")

    modelo = ModeloVulnMiner.cargar()
    resultado = analizar(PROYECTO, modelo)
    guardar_json(resultado, SALIDA / "reporte_vulnminer.json")
    guardar_html(resultado, SALIDA / "reporte_vulnminer.html")

    comp = comparar(ref, resultado)
    comp.to_csv(SALIDA / "comparacion.csv", index=False, encoding="utf-8")
    por_hallazgo(ref, resultado).to_csv(SALIDA / "hallazgos.csv", index=False, encoding="utf-8")
    resumen = resumir(comp, resultado)
    (SALIDA / "resumen.json").write_text(json.dumps(resumen, indent=2, ensure_ascii=False), encoding="utf-8")
    print(comp.to_string())
    print(json.dumps(resumen, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
