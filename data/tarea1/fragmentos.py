"""
Fragmentos nuevos para la Tarea 1 (evaluación con LIME).

Diez fragmentos escritos para esta tarea, que no forman parte del dataset de
entrenamiento. Están organizados en cinco pares: cada fragmento vulnerable
tiene una versión corregida que resuelve el problema de la forma recomendada,
de modo que la diferencia entre ambos es justamente el control de seguridad.
"""

FRAGMENTOS = [
    # ------------------------------------------------------------------ 1
    {
        "id": "T01", "par": 1, "tipo_archivo": "java", "vulnerable": 1, "cwe": "CWE-89",
        "titulo": "Búsqueda de clientes con SQL concatenado (Spring JdbcTemplate)",
        "justificacion": (
            "El parámetro lastName llega del usuario (@RequestParam) y se concatena dentro de la "
            "consulta SQL. Un valor como ' OR '1'='1 altera la consulta y devuelve todos los "
            "clientes: inyección SQL (CWE-89, A05:2025)."),
        "codigo": """@RestController
@RequestMapping("/api/customers")
public class CustomerSearchController {
    private final JdbcTemplate jdbc;

    public CustomerSearchController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String lastName) {
        String sql = "SELECT id, first_name, last_name FROM customers WHERE last_name = '" + lastName + "'";
        return jdbc.queryForList(sql);
    }
}
"""},
    {
        "id": "T02", "par": 1, "tipo_archivo": "java", "vulnerable": 0, "cwe": "CWE-89",
        "titulo": "Búsqueda de clientes con consulta parametrizada",
        "justificacion": (
            "La consulta usa el marcador ? y el valor se pasa como argumento separado a "
            "queryForList, así que el driver lo envía como dato y nunca como parte del SQL. "
            "No hay inyección posible."),
        "codigo": """@RestController
@RequestMapping("/api/customers")
public class CustomerSearchController {
    private final JdbcTemplate jdbc;

    public CustomerSearchController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String lastName) {
        String sql = "SELECT id, first_name, last_name FROM customers WHERE last_name = ?";
        return jdbc.queryForList(sql, lastName);
    }
}
"""},
    # ------------------------------------------------------------------ 2
    {
        "id": "T03", "par": 2, "tipo_archivo": "python", "vulnerable": 1, "cwe": "CWE-78",
        "titulo": "Diagnóstico de red con comando de shell (FastAPI)",
        "justificacion": (
            "El host recibido por query string se interpola en una cadena que se ejecuta con "
            "shell=True. Un valor como 8.8.8.8; cat /etc/passwd ejecuta comandos arbitrarios en "
            "el contenedor: inyección de comandos (CWE-78, A05:2025)."),
        "codigo": """import subprocess

from fastapi import APIRouter

router = APIRouter()


@router.get("/api/tools/ping")
def ping(host: str):
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return {"output": result.stdout}
"""},
    {
        "id": "T04", "par": 2, "tipo_archivo": "python", "vulnerable": 0, "cwe": "CWE-78",
        "titulo": "Diagnóstico de red con argumentos separados y validación",
        "justificacion": (
            "El host se valida como dirección IP con ipaddress (rechaza cualquier otro texto) y "
            "el comando se ejecuta como lista de argumentos sin shell, así que los caracteres "
            "especiales nunca se interpretan. Además tiene timeout."),
        "codigo": """import ipaddress
import subprocess

from fastapi import APIRouter, HTTPException

router = APIRouter()


@router.get("/api/tools/ping")
def ping(host: str):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")
    result = subprocess.run(["ping", "-c", "1", str(ip)], capture_output=True, text=True, timeout=5)
    return {"output": result.stdout}
"""},
    # ------------------------------------------------------------------ 3
    {
        "id": "T05", "par": 3, "tipo_archivo": "java", "vulnerable": 1, "cwe": "CWE-328",
        "titulo": "Hash de contraseñas con MD5",
        "justificacion": (
            "MD5 es un hash rápido y roto: no tiene sal ni factor de trabajo, y existen tablas "
            "precalculadas para revertirlo. Usarlo para contraseñas permite recuperarlas si se "
            "filtra la base de datos: hash débil (CWE-328, A04:2025)."),
        "codigo": """@Service
public class PasswordService {

    public String hash(String password) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }
}
"""},
    {
        "id": "T06", "par": 3, "tipo_archivo": "java", "vulnerable": 0, "cwe": "CWE-328",
        "titulo": "Hash de contraseñas con BCrypt",
        "justificacion": (
            "BCrypt es un algoritmo diseñado para contraseñas: incluye sal aleatoria y un factor "
            "de coste (12) que hace inviable la fuerza bruta. Es la recomendación de OWASP."),
        "codigo": """@Service
public class PasswordService {
    private final PasswordEncoder encoder = new BCryptPasswordEncoder(12);

    public String hash(String password) {
        return encoder.encode(password);
    }

    public boolean matches(String raw, String hashed) {
        return encoder.matches(raw, hashed);
    }
}
"""},
    # ------------------------------------------------------------------ 4
    {
        "id": "T07", "par": 4, "tipo_archivo": "python", "vulnerable": 1, "cwe": "CWE-347",
        "titulo": "JWT decodificado sin verificar la firma",
        "justificacion": (
            "jwt.decode se llama con verify_signature=False, así que cualquiera puede fabricar "
            "un token con el sub que quiera y suplantar a otro usuario: verificación de firma "
            "ausente (CWE-347, A04:2025 / API2:2023)."),
        "codigo": """import jwt
from fastapi import Header, HTTPException


def get_current_user(authorization: str = Header(...)):
    token = authorization.replace("Bearer ", "")
    payload = jwt.decode(token, options={"verify_signature": False})
    if "sub" not in payload:
        raise HTTPException(status_code=401)
    return payload["sub"]
"""},
    {
        "id": "T08", "par": 4, "tipo_archivo": "python", "vulnerable": 0, "cwe": "CWE-347",
        "titulo": "JWT verificado con secreto de entorno y algoritmo fijo",
        "justificacion": (
            "El token se verifica con un secreto leído de una variable de entorno y con la "
            "lista de algoritmos fijada en HS256, lo que impide tokens sin firma o con el "
            "algoritmo none. Un token inválido produce 401."),
        "codigo": """import os

import jwt
from fastapi import Header, HTTPException

SECRET = os.environ["JWT_SECRET"]


def get_current_user(authorization: str = Header(...)):
    token = authorization.removeprefix("Bearer ")
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")
    return payload["sub"]
"""},
    # ------------------------------------------------------------------ 5
    {
        "id": "T09", "par": 5, "tipo_archivo": "python", "vulnerable": 1, "cwe": "CWE-502",
        "titulo": "Restauración de carrito con pickle",
        "justificacion": (
            "El cuerpo de la petición se deserializa con pickle.loads. Pickle puede ejecutar "
            "código arbitrario durante la deserialización, así que un atacante obtiene ejecución "
            "remota con un payload preparado: deserialización insegura (CWE-502, A08:2025)."),
        "codigo": """import base64
import pickle

from fastapi import APIRouter, Request

router = APIRouter()


@router.post("/api/cart/restore")
async def restore_cart(request: Request):
    body = await request.body()
    cart = pickle.loads(base64.b64decode(body))
    return {"items": len(cart)}
"""},
    {
        "id": "T10", "par": 5, "tipo_archivo": "python", "vulnerable": 0, "cwe": "CWE-502",
        "titulo": "Restauración de carrito con JSON validado por Pydantic",
        "justificacion": (
            "El carrito llega como JSON y se valida contra un esquema Pydantic con tipos y "
            "límites (cantidad entre 1 y 50, máximo 100 elementos). JSON no puede contener "
            "código ejecutable."),
        "codigo": """from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter()


class CartItem(BaseModel):
    product_id: int
    quantity: int = Field(gt=0, le=50)


class Cart(BaseModel):
    items: list[CartItem] = Field(max_length=100)


@router.post("/api/cart/restore")
async def restore_cart(cart: Cart):
    return {"items": len(cart.items)}
"""},
]
