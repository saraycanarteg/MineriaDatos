"""
Casos controlados en Spring Boot y FastAPI (segunda ampliación del dataset).

La evaluación de la fase Assess y las explicaciones LIME de la Tarea 1 mostraron
dos problemas del primer dataset:

  * Las inyecciones, la deserialización, los hashes débiles o el path traversal
    solo aparecían con el estilo de OWASP Benchmark (servlets, `bar`, `keyA`),
    así que el modelo no los reconocía escritos como un controlador de Spring
    Boot o un endpoint de FastAPI.
  * En las plantillas de API, la versión vulnerable solía ser un controlador y
    la segura no, y el modelo aprendió que "endpoint = vulnerable".

Aquí cada debilidad se escribe con el estilo de un microservicio, y la versión
segura conserva la misma forma (mismo framework, mismo endpoint) y cambia solo
el control: marcador `?` o `:param`, lista de argumentos sin shell, BCrypt o
Argon2, lista blanca de hosts, verificación del propietario, etc. Así la única
diferencia aprendible entre ambas clases es el control de seguridad.

Se añaden también plantillas distintas para BOLA, BFLA, SSRF y asignación
masiva, las categorías de API con menos variedad en el primer dataset.
"""


def registrar(plantilla):
    # ------------------------------------------------------------------ SQL (CWE-89)
    plantilla("sqli-java-v1", "inyeccion_sql", "CWE-89", 1, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@SearchController {
    private final JdbcTemplate jdbcTemplate;

    public @E@SearchController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String status) {
        String sql = "SELECT * FROM @es@ WHERE status = '" + status + "'";
        return jdbcTemplate.queryForList(sql);
    }
}
""")
    plantilla("sqli-java-s1", "inyeccion_sql", "CWE-89", 0, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@SearchController {
    private final JdbcTemplate jdbcTemplate;

    public @E@SearchController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String status) {
        String sql = "SELECT * FROM @es@ WHERE status = ?";
        return jdbcTemplate.queryForList(sql, status);
    }
}
""")
    plantilla("sqli-java-v2", "inyeccion_sql", "CWE-89", 1, "java", "spring", """
@Repository
public class @E@QueryRepository {
    @PersistenceContext
    private EntityManager entityManager;

    @SuppressWarnings("unchecked")
    public List<@E@> findByName(String name) {
        return entityManager.createNativeQuery(
                "SELECT * FROM @es@ WHERE name LIKE '%" + name + "%'", @E@.class)
                .getResultList();
    }
}
""")
    plantilla("sqli-java-s2", "inyeccion_sql", "CWE-89", 0, "java", "spring", """
@Repository
public class @E@QueryRepository {
    @PersistenceContext
    private EntityManager entityManager;

    @SuppressWarnings("unchecked")
    public List<@E@> findByName(String name) {
        return entityManager.createNativeQuery(
                "SELECT * FROM @es@ WHERE name LIKE :name", @E@.class)
                .setParameter("name", "%" + name + "%")
                .getResultList();
    }
}
""")
    plantilla("sqli-java-v3", "inyeccion_sql", "CWE-89", 1, "java", "spring", """
@Service
public class @E@ReportService {
    @Autowired
    private DataSource dataSource;

    public int countByCustomer(String customerId) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM @es@ WHERE customer_id = " + customerId)) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }
}
""")
    plantilla("sqli-java-s3", "inyeccion_sql", "CWE-89", 0, "java", "spring", """
@Service
public class @E@ReportService {
    @Autowired
    private DataSource dataSource;

    public int countByCustomer(String customerId) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement stmt = conn.prepareStatement("SELECT COUNT(*) FROM @es@ WHERE customer_id = ?")) {
            stmt.setString(1, customerId);
            try (ResultSet rs = stmt.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        }
    }
}
""")
    plantilla("sqli-py-v1", "inyeccion_sql", "CWE-89", 1, "python", "fastapi", """
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session
from .database import get_db

router = APIRouter(prefix="@base@/@es@")


@router.get("/search")
def search_@es@(owner: str, db: Session = Depends(get_db)):
    query = text(f"SELECT * FROM @es@ WHERE owner = '{owner}'")
    return db.execute(query).mappings().all()
""")
    plantilla("sqli-py-s1", "inyeccion_sql", "CWE-89", 0, "python", "fastapi", """
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session
from .database import get_db

router = APIRouter(prefix="@base@/@es@")


@router.get("/search")
def search_@es@(owner: str, db: Session = Depends(get_db)):
    query = text("SELECT * FROM @es@ WHERE owner = :owner")
    return db.execute(query, {"owner": owner}).mappings().all()
""")
    plantilla("sqli-py-v2", "inyeccion_sql", "CWE-89", 1, "python", "fastapi", """
from fastapi import APIRouter
from .db import get_connection

router = APIRouter(prefix="@base@/@es@")


@router.get("/{@id@}/history")
def get_history(@id@: int, status: str = "open"):
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM history WHERE @e@_id = %s AND status = '%s'" % (@id@, status))
        return cur.fetchall()
""")
    plantilla("sqli-py-s2", "inyeccion_sql", "CWE-89", 0, "python", "fastapi", """
from fastapi import APIRouter
from .db import get_connection

router = APIRouter(prefix="@base@/@es@")


@router.get("/{@id@}/history")
def get_history(@id@: int, status: str = "open"):
    with get_connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM history WHERE @e@_id = %s AND status = %s", (@id@, status))
        return cur.fetchall()
""")
    plantilla("sqli-py-v3", "inyeccion_sql", "CWE-89", 1, "python", "fastapi", """
from sqlalchemy import text


def find_@es@_by_email(session, email: str):
    sql = "SELECT id, email FROM @es@ WHERE email = '{}'".format(email)
    return session.execute(text(sql)).fetchall()


def count_@es@(session) -> int:
    return session.execute(text("SELECT COUNT(*) FROM @es@")).scalar_one()
""")
    plantilla("sqli-py-s3", "inyeccion_sql", "CWE-89", 0, "python", "fastapi", """
from sqlalchemy import func, select

from .models import @E@


def find_@es@_by_email(session, email: str):
    stmt = select(@E@.id, @E@.email).where(@E@.email == email)
    return session.execute(stmt).fetchall()


def count_@es@(session) -> int:
    return session.execute(select(func.count()).select_from(@E@)).scalar_one()
""")

    # ------------------------------------------------- inyección de comandos (CWE-78)
    plantilla("cmdi-java-v1", "inyeccion_comandos", "CWE-78", 1, "java", "spring", """
@RestController
@RequestMapping("@base@/diagnostics")
public class DiagnosticsController {
    @GetMapping("/ping")
    public ResponseEntity<String> ping(@RequestParam String host) throws IOException {
        Process process = Runtime.getRuntime().exec("ping -c 1 " + host);
        return ResponseEntity.ok(new String(process.getInputStream().readAllBytes()));
    }
}
""")
    plantilla("cmdi-java-s1", "inyeccion_comandos", "CWE-78", 0, "java", "spring", """
@RestController
@RequestMapping("@base@/diagnostics")
public class DiagnosticsController {
    private static final Pattern HOSTNAME = Pattern.compile("^[a-zA-Z0-9.-]{1,253}$");

    @GetMapping("/ping")
    public ResponseEntity<String> ping(@RequestParam String host) throws IOException {
        if (!HOSTNAME.matcher(host).matches()) {
            return ResponseEntity.badRequest().body("Invalid host");
        }
        Process process = new ProcessBuilder("ping", "-c", "1", host).start();
        return ResponseEntity.ok(new String(process.getInputStream().readAllBytes()));
    }
}
""")
    plantilla("cmdi-java-v2", "inyeccion_comandos", "CWE-78", 1, "java", "spring", """
@Service
public class @E@BackupService {
    public void backup(String name) throws IOException, InterruptedException {
        ProcessBuilder builder = new ProcessBuilder("sh", "-c", "tar -czf /backups/" + name + ".tgz /data/@es@");
        builder.redirectErrorStream(true);
        builder.start().waitFor();
    }
}
""")
    plantilla("cmdi-java-s2", "inyeccion_comandos", "CWE-78", 0, "java", "spring", """
@Service
public class @E@BackupService {
    public void backup(String name) throws IOException, InterruptedException {
        if (!name.matches("^[a-z0-9-]{1,40}$")) {
            throw new IllegalArgumentException("Invalid backup name");
        }
        ProcessBuilder builder = new ProcessBuilder("tar", "-czf", "/backups/" + name + ".tgz", "/data/@es@");
        builder.redirectErrorStream(true);
        builder.start().waitFor();
    }
}
""")
    plantilla("cmdi-py-v1", "inyeccion_comandos", "CWE-78", 1, "python", "fastapi", """
import subprocess

from fastapi import APIRouter

router = APIRouter(prefix="@base@/diagnostics")


@router.get("/ping")
def ping(host: str):
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return {"output": result.stdout}
""")
    plantilla("cmdi-py-s1", "inyeccion_comandos", "CWE-78", 0, "python", "fastapi", """
import ipaddress
import subprocess

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="@base@/diagnostics")


@router.get("/ping")
def ping(host: str):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True)
    return {"output": result.stdout}
""")
    plantilla("cmdi-py-v2", "inyeccion_comandos", "CWE-78", 1, "python", "fastapi", """
import os

from fastapi import APIRouter

router = APIRouter()


@router.post("@base@/@es@/{@id@}/thumbnail")
def make_thumbnail(@id@: int, filename: str):
    os.system("convert /uploads/" + filename + " -resize 200x200 /thumbs/" + filename)
    return {"status": "queued"}
""")
    plantilla("cmdi-py-s2", "inyeccion_comandos", "CWE-78", 0, "python", "fastapi", """
import subprocess
from pathlib import Path

from fastapi import APIRouter

router = APIRouter()


@router.post("@base@/@es@/{@id@}/thumbnail")
def make_thumbnail(@id@: int, filename: str):
    safe_name = Path(filename).name
    subprocess.run(["convert", f"/uploads/{safe_name}", "-resize", "200x200", f"/thumbs/{safe_name}"], check=True)
    return {"status": "queued"}
""")

    # ------------------------------------------------------ deserialización (CWE-502)
    plantilla("deser-java-v1", "deserializacion", "CWE-502", 1, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@ImportController {
    @PostMapping(value = "/import", consumes = "application/octet-stream")
    public ResponseEntity<String> importData(HttpServletRequest request) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(request.getInputStream())) {
            @E@ @e@ = (@E@) in.readObject();
            return ResponseEntity.ok("Imported " + @e@.getId());
        }
    }
}
""")
    plantilla("deser-java-s1", "deserializacion", "CWE-502", 0, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@ImportController {
    private final ObjectMapper objectMapper = new ObjectMapper();

    @PostMapping(value = "/import", consumes = "application/json")
    public ResponseEntity<String> importData(@Valid @RequestBody @E@Dto dto) {
        @E@ @e@ = objectMapper.convertValue(dto, @E@.class);
        return ResponseEntity.ok("Imported " + @e@.getId());
    }
}
""")
    plantilla("deser-java-v2", "deserializacion", "CWE-502", 1, "java", "spring", """
@Configuration
public class JacksonConfig {
    @Bean
    public ObjectMapper objectMapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL);
        mapper.registerModule(new JavaTimeModule());
        return mapper;
    }
}
""")
    plantilla("deser-java-s2", "deserializacion", "CWE-502", 0, "java", "spring", """
@Configuration
public class JacksonConfig {
    @Bean
    public ObjectMapper objectMapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true);
        mapper.registerModule(new JavaTimeModule());
        return mapper;
    }
}
""")
    plantilla("deser-py-v1", "deserializacion", "CWE-502", 1, "python", "fastapi", """
import base64
import pickle

from fastapi import APIRouter, Cookie

router = APIRouter()


@router.get("@base@/cart")
def get_cart(cart: str = Cookie(None)):
    items = pickle.loads(base64.b64decode(cart)) if cart else []
    return {"items": items}
""")
    plantilla("deser-py-s1", "deserializacion", "CWE-502", 0, "python", "fastapi", """
import base64
import json

from fastapi import APIRouter, Cookie
from pydantic import TypeAdapter

router = APIRouter()
CartItems = TypeAdapter(list[int])


@router.get("@base@/cart")
def get_cart(cart: str = Cookie(None)):
    items = CartItems.validate_python(json.loads(base64.b64decode(cart))) if cart else []
    return {"items": items}
""")
    plantilla("deser-py-v2", "deserializacion", "CWE-502", 1, "python", "fastapi", """
import yaml
from fastapi import APIRouter, UploadFile

router = APIRouter(prefix="@base@/@es@")


@router.post("/import")
async def import_@es@(file: UploadFile):
    data = yaml.load(await file.read(), Loader=yaml.Loader)
    return {"imported": len(data)}
""")
    plantilla("deser-py-s2", "deserializacion", "CWE-502", 0, "python", "fastapi", """
import yaml
from fastapi import APIRouter, UploadFile

router = APIRouter(prefix="@base@/@es@")


@router.post("/import")
async def import_@es@(file: UploadFile):
    data = yaml.safe_load(await file.read())
    return {"imported": len(data)}
""")

    # ------------------------------------------------------ hash débil (CWE-328)
    plantilla("hash-java-v1", "hash_debil", "CWE-328", 1, "java", "spring", """
@Service
public class PasswordService {
    public String hash(String password) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }

    public boolean matches(String password, String stored) throws NoSuchAlgorithmException {
        return hash(password).equals(stored);
    }
}
""")
    plantilla("hash-java-s1", "hash_debil", "CWE-328", 0, "java", "spring", """
@Service
public class PasswordService {
    private final PasswordEncoder encoder = new BCryptPasswordEncoder(12);

    public String hash(String password) {
        return encoder.encode(password);
    }

    public boolean matches(String password, String stored) {
        return encoder.matches(password, stored);
    }
}
""")
    plantilla("hash-java-v2", "hash_debil", "CWE-328", 1, "java", "spring", """
@Component
public class WebhookSigner {
    @Value("${webhook.secret}")
    private String secret;

    public String sign(String payload) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] digest = md.digest((secret + payload).getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(digest);
    }
}
""")
    plantilla("hash-java-s2", "hash_debil", "CWE-328", 0, "java", "spring", """
@Component
public class WebhookSigner {
    @Value("${webhook.secret}")
    private String secret;

    public String sign(String payload) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return Base64.getEncoder().encodeToString(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
    }
}
""")
    plantilla("hash-py-v1", "hash_debil", "CWE-328", 1, "python", "fastapi", """
import hashlib


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def verify_password(password: str, hashed: str) -> bool:
    return hash_password(password) == hashed
""")
    plantilla("hash-py-s1", "hash_debil", "CWE-328", 0, "python", "fastapi", """
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    return pwd_context.verify(password, hashed)
""")
    plantilla("hash-py-v2", "hash_debil", "CWE-328", 1, "python", "fastapi", """
import hashlib
import os

WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"].encode()


def sign_payload(payload: bytes) -> str:
    return hashlib.sha1(WEBHOOK_SECRET + payload).hexdigest()
""")
    plantilla("hash-py-s2", "hash_debil", "CWE-328", 0, "python", "fastapi", """
import hashlib
import hmac
import os

WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"].encode()


def sign_payload(payload: bytes) -> str:
    return hmac.new(WEBHOOK_SECRET, payload, hashlib.sha256).hexdigest()
""")

    # ------------------------------------------------ cifrado débil (CWE-327)
    plantilla("crypto-java-v1", "cifrado_debil", "CWE-327", 1, "java", "spring", """
@Component
public class CardEncryptor {
    private final SecretKeySpec key;

    public CardEncryptor(@Value("${crypto.key}") String key) {
        this.key = new SecretKeySpec(Base64.getDecoder().decode(key), "DES");
    }

    public String encrypt(String cardNumber) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return Base64.getEncoder().encodeToString(cipher.doFinal(cardNumber.getBytes(StandardCharsets.UTF_8)));
    }
}
""")
    plantilla("crypto-java-s1", "cifrado_debil", "CWE-327", 0, "java", "spring", """
@Component
public class CardEncryptor {
    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    public CardEncryptor(@Value("${crypto.key}") String key) {
        this.key = new SecretKeySpec(Base64.getDecoder().decode(key), "AES");
    }

    public String encrypt(String cardNumber) throws GeneralSecurityException {
        byte[] iv = new byte[12];
        random.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] encrypted = cipher.doFinal(cardNumber.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(ByteBuffer.allocate(12 + encrypted.length).put(iv).put(encrypted).array());
    }
}
""")
    plantilla("crypto-py-v1", "cifrado_debil", "CWE-327", 1, "python", "fastapi", """
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad


def encrypt_card(card_number: str, key: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(pad(card_number.encode(), 8))
""")
    plantilla("crypto-py-s1", "cifrado_debil", "CWE-327", 0, "python", "fastapi", """
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_card(card_number: str, key: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, card_number.encode(), None)
""")

    # -------------------------------------------- aleatoriedad insegura (CWE-330)
    plantilla("rand-java-v1", "aleatorio_debil", "CWE-330", 1, "java", "spring", """
@Service
public class PasswordResetService {
    private final Random random = new Random();

    @Autowired
    private ResetTokenStore tokenStore;

    public String createResetToken(String email) {
        String token = Long.toHexString(random.nextLong()) + Long.toHexString(random.nextLong());
        tokenStore.save(email, token);
        return token;
    }
}
""")
    plantilla("rand-java-s1", "aleatorio_debil", "CWE-330", 0, "java", "spring", """
@Service
public class PasswordResetService {
    private final SecureRandom random = new SecureRandom();

    @Autowired
    private ResetTokenStore tokenStore;

    public String createResetToken(String email) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        tokenStore.save(email, token);
        return token;
    }
}
""")
    plantilla("rand-py-v1", "aleatorio_debil", "CWE-330", 1, "python", "fastapi", """
import random
import string

from .store import token_store


def create_reset_token(email: str) -> str:
    token = "".join(random.choices(string.ascii_letters + string.digits, k=32))
    token_store.save(email, token)
    return token
""")
    plantilla("rand-py-s1", "aleatorio_debil", "CWE-330", 0, "python", "fastapi", """
import secrets

from .store import token_store


def create_reset_token(email: str) -> str:
    token = secrets.token_urlsafe(32)
    token_store.save(email, token)
    return token
""")

    # --------------------------------------------------- path traversal (CWE-22)
    plantilla("path-java-v1", "path_traversal", "CWE-22", 1, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@/files")
public class @E@FileController {
    private static final Path UPLOAD_DIR = Paths.get("/var/data/@es@");

    @GetMapping("/download")
    public ResponseEntity<byte[]> download(@RequestParam String file) throws IOException {
        byte[] content = Files.readAllBytes(UPLOAD_DIR.resolve(file));
        return ResponseEntity.ok(content);
    }
}
""")
    plantilla("path-java-s1", "path_traversal", "CWE-22", 0, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@/files")
public class @E@FileController {
    private static final Path UPLOAD_DIR = Paths.get("/var/data/@es@").toAbsolutePath().normalize();

    @GetMapping("/download")
    public ResponseEntity<byte[]> download(@RequestParam String file) throws IOException {
        Path target = UPLOAD_DIR.resolve(file).normalize();
        if (!target.startsWith(UPLOAD_DIR)) {
            return ResponseEntity.badRequest().build();
        }
        return ResponseEntity.ok(Files.readAllBytes(target));
    }
}
""")
    plantilla("path-py-v1", "path_traversal", "CWE-22", 1, "python", "fastapi", """
import os

from fastapi import APIRouter
from fastapi.responses import FileResponse

router = APIRouter(prefix="@base@/@es@")
UPLOAD_DIR = "/var/data/@es@"


@router.get("/files")
def download(file: str):
    return FileResponse(os.path.join(UPLOAD_DIR, file))
""")
    plantilla("path-py-s1", "path_traversal", "CWE-22", 0, "python", "fastapi", """
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

router = APIRouter(prefix="@base@/@es@")
UPLOAD_DIR = Path("/var/data/@es@").resolve()


@router.get("/files")
def download(file: str):
    target = (UPLOAD_DIR / file).resolve()
    if not target.is_relative_to(UPLOAD_DIR):
        raise HTTPException(status_code=400, detail="Invalid file")
    return FileResponse(target)
""")

    # ------------------------------------------------------------------ XSS (CWE-79)
    plantilla("xss-java-v1", "xss", "CWE-79", 1, "java", "spring", """
@RestController
public class GreetingController {
    @GetMapping(value = "@base@/greeting", produces = MediaType.TEXT_HTML_VALUE)
    public String greeting(@RequestParam String name) {
        return "<html><body><h1>Hola, " + name + "</h1></body></html>";
    }
}
""")
    plantilla("xss-java-s1", "xss", "CWE-79", 0, "java", "spring", """
@RestController
public class GreetingController {
    @GetMapping(value = "@base@/greeting", produces = MediaType.TEXT_HTML_VALUE)
    public String greeting(@RequestParam String name) {
        return "<html><body><h1>Hola, " + HtmlUtils.htmlEscape(name) + "</h1></body></html>";
    }
}
""")
    plantilla("xss-py-v1", "xss", "CWE-79", 1, "python", "fastapi", """
from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter()


@router.get("@base@/search", response_class=HTMLResponse)
def search_page(q: str = ""):
    return f"<html><body><p>Resultados para: {q}</p></body></html>"
""")
    plantilla("xss-py-s1", "xss", "CWE-79", 0, "python", "fastapi", """
import html

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter()


@router.get("@base@/search", response_class=HTMLResponse)
def search_page(q: str = ""):
    return f"<html><body><p>Resultados para: {html.escape(q)}</p></body></html>"
""")

    # ------------------------------------------------------------------ XXE (CWE-611)
    plantilla("xxe-java-v1", "xxe", "CWE-611", 1, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@XmlImportController {
    @PostMapping(value = "/import", consumes = MediaType.APPLICATION_XML_VALUE)
    public int importXml(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        Document doc = factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
        return doc.getElementsByTagName("@e@").getLength();
    }
}
""")
    plantilla("xxe-java-s1", "xxe", "CWE-611", 0, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@XmlImportController {
    @PostMapping(value = "/import", consumes = MediaType.APPLICATION_XML_VALUE)
    public int importXml(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setExpandEntityReferences(false);
        Document doc = factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
        return doc.getElementsByTagName("@e@").getLength();
    }
}
""")
    plantilla("xxe-py-v1", "xxe", "CWE-611", 1, "python", "fastapi", """
from fastapi import APIRouter, Request
from lxml import etree

router = APIRouter(prefix="@base@/@es@")


@router.post("/import")
async def import_xml(request: Request):
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    root = etree.fromstring(await request.body(), parser)
    return {"items": len(root.findall("@e@"))}
""")
    plantilla("xxe-py-s1", "xxe", "CWE-611", 0, "python", "fastapi", """
from defusedxml import ElementTree
from fastapi import APIRouter, Request

router = APIRouter(prefix="@base@/@es@")


@router.post("/import")
async def import_xml(request: Request):
    root = ElementTree.fromstring(await request.body())
    return {"items": len(root.findall("@e@"))}
""")

    # ------------------------------------------------- redirección abierta (CWE-601)
    plantilla("redir-java-v1", "redireccion_abierta", "CWE-601", 1, "java", "spring", """
@Controller
public class LoginRedirectController {
    @GetMapping("@base@/login/success")
    public String afterLogin(@RequestParam(defaultValue = "/") String next) {
        return "redirect:" + next;
    }
}
""")
    plantilla("redir-java-s1", "redireccion_abierta", "CWE-601", 0, "java", "spring", """
@Controller
public class LoginRedirectController {
    @GetMapping("@base@/login/success")
    public String afterLogin(@RequestParam(defaultValue = "/") String next) {
        if (!next.startsWith("/") || next.startsWith("//")) {
            return "redirect:/";
        }
        return "redirect:" + next;
    }
}
""")
    plantilla("redir-py-v1", "redireccion_abierta", "CWE-601", 1, "python", "fastapi", """
from fastapi import APIRouter
from fastapi.responses import RedirectResponse

router = APIRouter()


@router.get("@base@/logout")
def logout(next: str = "/"):
    return RedirectResponse(next)
""")
    plantilla("redir-py-s1", "redireccion_abierta", "CWE-601", 0, "python", "fastapi", """
from fastapi import APIRouter
from fastapi.responses import RedirectResponse

router = APIRouter()
ALLOWED_REDIRECTS = {"/", "/login", "/dashboard"}


@router.get("@base@/logout")
def logout(next: str = "/"):
    target = next if next in ALLOWED_REDIRECTS else "/"
    return RedirectResponse(target)
""")

    # ------------------------------------------------ inyección de código (CWE-94)
    plantilla("codeinj-java-v1", "inyeccion_codigo", "CWE-94", 1, "java", "spring", """
@RestController
public class PricingRuleController {
    private final ExpressionParser parser = new SpelExpressionParser();

    @PostMapping("@base@/pricing/evaluate")
    public Object evaluate(@RequestBody String rule) {
        return parser.parseExpression(rule).getValue();
    }
}
""")
    plantilla("codeinj-java-s1", "inyeccion_codigo", "CWE-94", 0, "java", "spring", """
@RestController
public class PricingRuleController {
    private final ExpressionParser parser = new SpelExpressionParser();

    @PostMapping("@base@/pricing/evaluate")
    public Object evaluate(@Valid @RequestBody PricingRequest request) {
        EvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        return parser.parseExpression(request.getRule()).getValue(context, request.getItem());
    }
}
""")
    plantilla("codeinj-py-v1", "inyeccion_codigo", "CWE-94", 1, "python", "fastapi", """
from fastapi import APIRouter

router = APIRouter()


@router.get("@base@/calc")
def calculate(expression: str):
    return {"result": eval(expression)}
""")
    plantilla("codeinj-py-s1", "inyeccion_codigo", "CWE-94", 0, "python", "fastapi", """
import ast
import operator

from fastapi import APIRouter

router = APIRouter()
OPERATORS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}


def _evaluate(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in OPERATORS:
        return OPERATORS[type(node.op)](_evaluate(node.left), _evaluate(node.right))
    raise ValueError("Unsupported expression")


@router.get("@base@/calc")
def calculate(expression: str):
    return {"result": _evaluate(ast.parse(expression, mode="eval").body)}
""")

    # --------------------------------------------------- cookie sin Secure (CWE-614)
    plantilla("cookie-java-v1", "cookie_insegura", "CWE-614", 1, "java", "spring", """
@RestController
@RequestMapping("@base@/session")
public class SessionController {
    @Autowired
    private AuthService authService;

    @PostMapping
    public ResponseEntity<Void> create(@Valid @RequestBody LoginRequest request) {
        String token = authService.login(request.getUsername(), request.getPassword());
        ResponseCookie cookie = ResponseCookie.from("SESSION", token).path("/").build();
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie.toString()).build();
    }
}
""")
    plantilla("cookie-java-s1", "cookie_insegura", "CWE-614", 0, "java", "spring", """
@RestController
@RequestMapping("@base@/session")
public class SessionController {
    @Autowired
    private AuthService authService;

    @PostMapping
    public ResponseEntity<Void> create(@Valid @RequestBody LoginRequest request) {
        String token = authService.login(request.getUsername(), request.getPassword());
        ResponseCookie cookie = ResponseCookie.from("SESSION", token).path("/")
                .httpOnly(true).secure(true).sameSite("Strict").build();
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie.toString()).build();
    }
}
""")
    plantilla("cookie-py-v1", "cookie_insegura", "CWE-614", 1, "python", "fastapi", """
from fastapi import APIRouter, Response
from .schemas import LoginRequest
from .security import login

router = APIRouter()


@router.post("@base@/session")
def create_session(data: LoginRequest, response: Response):
    token = login(data.username, data.password)
    response.set_cookie("session", token)
    return {"ok": True}
""")
    plantilla("cookie-py-s1", "cookie_insegura", "CWE-614", 0, "python", "fastapi", """
from fastapi import APIRouter, Response
from .schemas import LoginRequest
from .security import login

router = APIRouter()


@router.post("@base@/session")
def create_session(data: LoginRequest, response: Response):
    token = login(data.username, data.password)
    response.set_cookie("session", token, httponly=True, secure=True, samesite="strict")
    return {"ok": True}
""")

    # ---------------------------------------------- BOLA: variantes nuevas (CWE-639)
    plantilla("bola-java-v4", "bola", "CWE-639", 1, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@HistoryController {
    @Autowired
    private @E@Repository repository;

    @GetMapping("/history")
    public List<@E@> history(@RequestParam Long userId) {
        return repository.findByUserIdOrderByCreatedAtDesc(userId);
    }
}
""")
    plantilla("bola-java-s4", "bola", "CWE-639", 0, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@HistoryController {
    @Autowired
    private @E@Repository repository;

    @GetMapping("/history")
    public List<@E@> history(@AuthenticationPrincipal CustomUserDetails user) {
        return repository.findByUserIdOrderByCreatedAtDesc(user.getId());
    }
}
""")
    plantilla("bola-py-v3", "bola", "CWE-639", 1, "python", "fastapi", """
from fastapi import APIRouter, Depends
from .auth import get_current_user
from .database import get_db
from .models import @E@

router = APIRouter()


@router.get("@base@/users/{user_id}/@es@")
def list_user_@es@(user_id: int, db=Depends(get_db), current_user=Depends(get_current_user)):
    return db.query(@E@).filter(@E@.user_id == user_id).limit(50).all()
""")
    plantilla("bola-py-s3", "bola", "CWE-639", 0, "python", "fastapi", """
from fastapi import APIRouter, Depends, HTTPException
from .auth import get_current_user
from .database import get_db
from .models import @E@

router = APIRouter()


@router.get("@base@/users/{user_id}/@es@")
def list_user_@es@(user_id: int, db=Depends(get_db), current_user=Depends(get_current_user)):
    if current_user.id != user_id:
        raise HTTPException(status_code=403, detail="Forbidden")
    return db.query(@E@).filter(@E@.user_id == user_id).limit(50).all()
""")

    # ---------------------------------------------- BFLA: variantes nuevas (CWE-285)
    plantilla("bfla-java-v3", "bfla", "CWE-285", 1, "java", "spring", """
@RestController
@RequestMapping("@base@/admin/@es@")
public class @E@RefundController {
    @Autowired
    private @E@Service service;

    @PostMapping("/{@id@}/refund")
    public ResponseEntity<Void> refund(@PathVariable Long @id@, @RequestHeader("X-User-Role") String role) {
        if (!"ADMIN".equals(role)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
        service.refund(@id@);
        return ResponseEntity.ok().build();
    }
}
""")
    plantilla("bfla-java-s3", "bfla", "CWE-285", 0, "java", "spring", """
@RestController
@RequestMapping("@base@/admin/@es@")
public class @E@RefundController {
    @Autowired
    private @E@Service service;

    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/{@id@}/refund")
    public ResponseEntity<Void> refund(@PathVariable Long @id@) {
        service.refund(@id@);
        return ResponseEntity.ok().build();
    }
}
""")
    plantilla("bfla-py-v3", "bfla", "CWE-285", 1, "python", "fastapi", """
from fastapi import APIRouter, Depends, Header
from .database import get_db
from .models import @E@

router = APIRouter()


@router.post("@base@/@es@/{@id@}/approve")
def approve_@e@(@id@: int, x_role: str = Header("user"), db=Depends(get_db)):
    if x_role == "manager":
        db.get(@E@, @id@).status = "approved"
        db.commit()
    return {"status": "ok"}
""")
    plantilla("bfla-py-s3", "bfla", "CWE-285", 0, "python", "fastapi", """
from fastapi import APIRouter, Depends, HTTPException
from .auth import get_current_user
from .database import get_db
from .models import @E@

router = APIRouter()


@router.post("@base@/@es@/{@id@}/approve")
def approve_@e@(@id@: int, db=Depends(get_db), user=Depends(get_current_user)):
    if "manager" not in user.roles:
        raise HTTPException(status_code=403, detail="Manager role required")
    db.get(@E@, @id@).status = "approved"
    db.commit()
    return {"status": "approved"}
""")

    # ---------------------------------------------- SSRF: variantes nuevas (CWE-918)
    plantilla("ssrf-java-v3", "ssrf", "CWE-918", 1, "java", "spring", """
@Service
public class @E@ImageService {
    private final WebClient webClient = WebClient.create();

    public byte[] fetchImage(String imageUrl) {
        return webClient.get().uri(imageUrl).retrieve().bodyToMono(byte[].class).block();
    }
}
""")
    plantilla("ssrf-java-s3", "ssrf", "CWE-918", 0, "java", "spring", """
@Service
public class @E@ImageService {
    private final WebClient webClient = WebClient.create();

    public byte[] fetchImage(String imageUrl) throws UnknownHostException {
        URI uri = URI.create(imageUrl);
        InetAddress address = InetAddress.getByName(uri.getHost());
        if (!"https".equals(uri.getScheme()) || address.isLoopbackAddress()
                || address.isSiteLocalAddress() || address.isLinkLocalAddress()) {
            throw new IllegalArgumentException("URL not allowed");
        }
        return webClient.get().uri(uri).retrieve().bodyToMono(byte[].class).block();
    }
}
""")
    plantilla("ssrf-py-v3", "ssrf", "CWE-918", 1, "python", "fastapi", """
from urllib.request import urlopen

from fastapi import APIRouter
from .storage import storage

router = APIRouter()


@router.post("@base@/@es@/{@id@}/avatar")
def import_avatar(@id@: int, avatar_url: str):
    with urlopen(avatar_url, timeout=5) as response:
        content = response.read()
    storage.save(f"@es@/{@id@}.png", content)
    return {"size": len(content)}
""")
    plantilla("ssrf-py-s3", "ssrf", "CWE-918", 0, "python", "fastapi", """
import ipaddress
import socket
from urllib.parse import urlparse
from urllib.request import urlopen

from fastapi import APIRouter, HTTPException
from .storage import storage

router = APIRouter()


def _is_public(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    address = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
    return not (address.is_private or address.is_loopback or address.is_link_local)


@router.post("@base@/@es@/{@id@}/avatar")
def import_avatar(@id@: int, avatar_url: str):
    if not _is_public(avatar_url):
        raise HTTPException(status_code=400, detail="URL not allowed")
    with urlopen(avatar_url, timeout=5) as response:
        content = response.read()
    storage.save(f"@es@/{@id@}.png", content)
    return {"size": len(content)}
""")

    # ------------------------------------ asignación masiva: variantes nuevas (CWE-915)
    plantilla("mass-java-v3", "asignacion_masiva", "CWE-915", 1, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@PatchController {
    @Autowired
    private @E@Repository repository;
    @Autowired
    private ObjectMapper objectMapper;

    @PatchMapping("/{@id@}")
    public @E@ patch(@PathVariable Long @id@, @RequestBody Map<String, Object> changes) throws JsonMappingException {
        @E@ entity = repository.findById(@id@).orElseThrow();
        objectMapper.updateValue(entity, changes);
        return repository.save(entity);
    }
}
""")
    plantilla("mass-java-s3", "asignacion_masiva", "CWE-915", 0, "java", "spring", """
@RestController
@RequestMapping("@base@/@es@")
public class @E@PatchController {
    @Autowired
    private @E@Repository repository;

    @PatchMapping("/{@id@}")
    public @E@ patch(@PathVariable Long @id@, @Valid @RequestBody @E@PatchDto changes) {
        @E@ entity = repository.findById(@id@).orElseThrow();
        if (changes.description() != null) {
            entity.setDescription(changes.description());
        }
        return repository.save(entity);
    }
}
""")
    plantilla("mass-py-v3", "asignacion_masiva", "CWE-915", 1, "python", "fastapi", """
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from .auth import get_current_user
from .database import get_db

router = APIRouter()


class UserUpdate(BaseModel):
    email: str | None = None
    display_name: str | None = None
    role: str | None = None
    is_admin: bool | None = None


@router.patch("@base@/users/me")
def update_me(data: UserUpdate, db=Depends(get_db), current_user=Depends(get_current_user)):
    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(current_user, field, value)
    db.commit()
    return current_user
""")
    plantilla("mass-py-s3", "asignacion_masiva", "CWE-915", 0, "python", "fastapi", """
from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from .auth import get_current_user
from .database import get_db

router = APIRouter()


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr | None = None
    display_name: str | None = Field(default=None, max_length=60)


@router.patch("@base@/users/me")
def update_me(data: UserUpdate, db=Depends(get_db), current_user=Depends(get_current_user)):
    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(current_user, field, value)
    db.commit()
    return current_user
""")
