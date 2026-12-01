"""
Base de conocimiento por CWE para los reportes.

El modelo decide si un fragmento es vulnerable y a qué CWE corresponde; esta
tabla solo aporta el texto que acompaña al hallazgo: descripción del problema,
severidad base con su justificación y recomendación de remediación.

La severidad es independiente de la confianza del modelo, como pide el
enunciado: la confianza dice qué tan seguro está el modelo de que el patrón
existe; la severidad, qué tan grave sería si existe. Se parte de una severidad
base por tipo de debilidad (impacto típico según OWASP y CWE) y se ajusta con
el contexto del fragmento (por ejemplo, si está expuesto en un endpoint REST).

`revision_manual` marca las debilidades que, según el enunciado, no pueden
confirmarse con análisis estático: autorización a nivel de objeto o función,
lógica de negocio y monitoreo.
"""

NIVELES = ["Baja", "Media", "Alta", "Critica"]


def _c(titulo, severidad, justificacion, recomendacion, revision_manual=False):
    return {"titulo": titulo, "severidad": severidad, "justificacion": justificacion,
            "recomendacion": recomendacion, "revision_manual": revision_manual}


CONOCIMIENTO = {
    # -------------------------------------------------------------- A01
    "CWE-22": _c(
        "Ruta de archivo construida con datos del usuario (path traversal)", "Alta",
        "Permite leer o escribir archivos fuera del directorio previsto, incluidos secretos y configuración.",
        "Normalizar la ruta (Path.resolve / getCanonicalPath) y comprobar que queda dentro del directorio "
        "base; usar listas blancas de nombres de archivo en lugar de rutas recibidas."),
    "CWE-601": _c(
        "Redirección a una URL controlada por el usuario (open redirect)", "Media",
        "Facilita phishing y robo de tokens, pero requiere interacción de la víctima.",
        "Redirigir solo a rutas relativas o a dominios de una lista blanca; no usar la URL recibida tal cual."),
    "CWE-639": _c(
        "Acceso a un objeto por su identificador sin verificar que pertenece al usuario (BOLA)", "Alta",
        "Permite leer o modificar recursos de otros usuarios cambiando el identificador de la petición.",
        "Filtrar cada consulta por el usuario autenticado (findByIdAndOwnerId, where: { id, ownerId: user.id }) "
        "o comprobar el propietario antes de devolver o modificar el recurso; responder 404 si no le pertenece.",
        revision_manual=True),
    "CWE-285": _c(
        "Operación privilegiada sin control de rol (autorización a nivel de función)", "Alta",
        "Un usuario sin privilegios puede ejecutar funciones administrativas.",
        "Proteger el endpoint con el rol requerido (@PreAuthorize(\"hasRole('ADMIN')\") en Spring, dependencia "
        "require_role en FastAPI, @Roles('admin') con RolesGuard en NestJS, middleware de autorización en "
        "Express) y denegar por defecto.", revision_manual=True),
    "CWE-918": _c(
        "Petición saliente a una URL controlada por el usuario (SSRF)", "Alta",
        "Permite alcanzar servicios internos del clúster, metadatos de la nube o puertos no expuestos.",
        "Validar esquema y host contra una lista blanca, resolver y bloquear direcciones privadas, y no "
        "seguir redirecciones."),
    # -------------------------------------------------------------- A02
    "CWE-16": _c(
        "Configuración insegura del servicio", "Media",
        "Expone información de diagnóstico o funcionalidad que no debería estar disponible en producción.",
        "Revisar la configuración por entorno: desactivar consolas y endpoints de diagnóstico, limitar los "
        "endpoints de actuator expuestos y no incluir trazas en las respuestas de error."),
    "CWE-942": _c(
        "Política CORS que acepta cualquier origen", "Media",
        "Cualquier sitio puede hacer peticiones al API desde el navegador de un usuario autenticado.",
        "Declarar explícitamente los orígenes permitidos; nunca combinar '*' con credenciales."),
    "CWE-489": _c(
        "Modo de depuración activo", "Media",
        "El modo debug expone trazas, recarga de código o consolas interactivas.",
        "Desactivar debug y recarga automática fuera de desarrollo; controlar el modo con variables de entorno."),
    "CWE-614": _c(
        "Cookie sensible sin el atributo Secure", "Media",
        "La cookie puede viajar por HTTP sin cifrar y ser interceptada.",
        "Marcar las cookies de sesión con Secure, HttpOnly y SameSite."),
    "CWE-611": _c(
        "Parser XML con entidades externas habilitadas (XXE)", "Alta",
        "Permite leer archivos del servidor o hacer peticiones internas mediante entidades externas.",
        "Deshabilitar DTD y entidades externas en el parser (disallow-doctype-decl) o usar defusedxml."),
    "CWE-250": _c(
        "Contenedor ejecutado con privilegios innecesarios", "Alta",
        "Si el servicio es comprometido, el atacante obtiene privilegios de root en el contenedor o el host.",
        "Definir un usuario sin privilegios (USER app), evitar privileged: true y el montaje de docker.sock, "
        "y usar no-new-privileges."),
    # -------------------------------------------------------------- A03
    "CWE-1104": _c(
        "Dependencia con versión desactualizada o con vulnerabilidades conocidas", "Alta",
        "Las dependencias con CVE públicos tienen exploits disponibles (por ejemplo, log4j 2.14.1).",
        "Actualizar a la versión vigente, fijar versiones y revisar las dependencias con una herramienta de "
        "análisis de composición (OWASP Dependency-Check, pip-audit, npm audit)."),
    # -------------------------------------------------------------- A04
    "CWE-327": _c(
        "Algoritmo criptográfico débil o modo inseguro", "Alta",
        "DES, RC4 o el modo ECB no protegen la confidencialidad de los datos.",
        "Usar AES-GCM (o ChaCha20-Poly1305) con claves de 256 bits gestionadas fuera del código."),
    "CWE-328": _c(
        "Función hash débil", "Alta",
        "MD5 y SHA-1 tienen colisiones conocidas y se invierten fácilmente si protegen contraseñas.",
        "Usar SHA-256 o superior para integridad y BCrypt, Argon2 o PBKDF2 para contraseñas."),
    "CWE-330": _c(
        "Generador de números aleatorios no criptográfico", "Media",
        "Los valores de java.util.Random o random son predecibles si se usan para tokens o identificadores.",
        "Usar SecureRandom en Java o el módulo secrets en Python para cualquier valor de seguridad."),
    "CWE-319": _c(
        "Comunicación en texto plano (HTTP sin TLS)", "Media",
        "Los datos y tokens que viajan por HTTP pueden leerse o modificarse en tránsito.",
        "Publicar el API solo por HTTPS (servers con https:// en la definición OpenAPI), redirigir HTTP a "
        "HTTPS y activar HSTS."),
    "CWE-347": _c(
        "Token firmado aceptado sin verificar la firma", "Critica",
        "Cualquiera puede fabricar un JWT con la identidad que quiera y suplantar a otro usuario.",
        "Verificar siempre la firma con la clave correcta y fijar la lista de algoritmos aceptados "
        "(parseClaimsJws, jwt.decode(..., algorithms=[...]) en Python, jwt.verify o JwtService.verify en Node; "
        "jwt.decode de jsonwebtoken no verifica la firma)."),
    # -------------------------------------------------------------- A05
    "CWE-89": _c(
        "Consulta SQL construida con datos del usuario (inyección SQL)", "Critica",
        "Permite leer, modificar o borrar datos de la base de datos y, en algunos motores, ejecutar comandos.",
        "Usar consultas parametrizadas (PreparedStatement, marcadores ?, :param o $1, QueryBuilder con "
        "parámetros, ORM) y nunca concatenar ni interpolar entradas en el SQL."),
    "CWE-78": _c(
        "Comando del sistema construido con datos del usuario (inyección de comandos)", "Critica",
        "Permite ejecutar comandos arbitrarios en el contenedor del servicio.",
        "Evitar la shell: pasar el comando como lista de argumentos (ProcessBuilder, subprocess sin shell, "
        "execFile), validar la entrada con una lista blanca y, si es posible, usar una API en lugar de un "
        "comando externo."),
    "CWE-79": _c(
        "Salida HTML con datos del usuario sin codificar (XSS)", "Alta",
        "Permite ejecutar scripts en el navegador de otros usuarios y robar sus sesiones.",
        "Codificar la salida según el contexto (plantillas con auto-escape, Encode.forHtml) y definir una "
        "Content-Security-Policy."),
    "CWE-90": _c(
        "Filtro LDAP construido con datos del usuario (inyección LDAP)", "Alta",
        "Permite alterar la búsqueda en el directorio y eludir la autenticación.",
        "Escapar los caracteres especiales del filtro LDAP o usar filtros parametrizados."),
    "CWE-643": _c(
        "Expresión XPath construida con datos del usuario (inyección XPath)", "Alta",
        "Permite extraer información del documento XML no destinada al usuario.",
        "Usar XPath parametrizado (variables) o validar la entrada con una lista blanca."),
    "CWE-94": _c(
        "Evaluación dinámica de código con datos del usuario (inyección de código)", "Critica",
        "Permite ejecutar código arbitrario en el proceso del servicio.",
        "Eliminar eval/exec/ScriptEngine sobre entradas; usar un parser específico (por ejemplo, "
        "ast.literal_eval o JSON)."),
    # -------------------------------------------------------------- A06
    "CWE-501": _c(
        "Dato no confiable guardado en un contexto de confianza (violación de límite de confianza)", "Media",
        "Datos del usuario almacenados en la sesión pueden usarse más tarde como si fueran confiables.",
        "Validar los datos antes de guardarlos en la sesión y separar los datos confiables de los recibidos.",
        revision_manual=True),
    "CWE-770": _c(
        "Recurso sin límite de tamaño o de uso", "Media",
        "Permite agotar memoria, CPU o base de datos con peticiones grandes o masivas (denegación de servicio).",
        "Imponer límites: paginación con tamaño máximo, tamaño máximo de carga, timeouts y rate limiting.",
        revision_manual=True),
    # -------------------------------------------------------------- A07
    "CWE-287": _c(
        "Autenticación incorrecta", "Alta",
        "Permite acceder al servicio sin credenciales válidas o con credenciales de otro usuario.",
        "Delegar la autenticación en un mecanismo estándar (Spring Security, OAuth2) y verificar la "
        "identidad en cada petición."),
    "CWE-306": _c(
        "Operación sensible sin autenticación", "Alta",
        "La operación puede invocarse sin identificar al usuario, lo que expone datos o acciones a cualquiera.",
        "Declarar un esquema de seguridad (securitySchemes) y exigirlo de forma global o en cada operación; "
        "dejar sin autenticación solo los endpoints públicos justificados (login, health)."),
    "CWE-798": _c(
        "Credencial o secreto escrito en el código o la configuración", "Alta",
        "Cualquiera con acceso al repositorio o a la imagen obtiene la credencial.",
        "Leer los secretos de variables de entorno o de un gestor de secretos, y rotar la credencial expuesta."),
    "CWE-307": _c(
        "Autenticación sin límite de intentos", "Alta",
        "Permite ataques de fuerza bruta o credential stuffing contra las cuentas.",
        "Limitar intentos por usuario e IP (rate limiting, bloqueo temporal; @Throttle en NestJS, "
        "express-rate-limit, slowapi) y registrar los fallos.",
        revision_manual=True),
    # -------------------------------------------------------------- A08
    "CWE-502": _c(
        "Deserialización de datos no confiables", "Critica",
        "Formatos como pickle o la serialización nativa de Java pueden ejecutar código al deserializar.",
        "Usar formatos de datos (JSON) con validación de esquema; si es imprescindible deserializar, usar "
        "listas blancas de clases (ObjectInputFilter) o yaml.safe_load."),
    "CWE-915": _c(
        "Asignación masiva de atributos del objeto", "Alta",
        "El cliente puede modificar campos que no debería (rol, saldo, propietario) enviándolos en la petición.",
        "Usar DTOs o esquemas con los campos permitidos explícitamente (extra='forbid', ValidationPipe con "
        "whitelist y forbidNonWhitelisted, additionalProperties: false en OpenAPI) y copiar solo esos campos "
        "a la entidad.", revision_manual=True),
    # -------------------------------------------------------------- A09
    "CWE-117": _c(
        "Datos del usuario escritos en el log sin neutralizar", "Media",
        "Permite falsificar o inyectar líneas en los registros y dificultar la auditoría.",
        "Usar logging parametrizado y eliminar saltos de línea de los valores recibidos.",
        revision_manual=True),
    "CWE-532": _c(
        "Información sensible escrita en el log", "Media",
        "Contraseñas o tokens en los logs quedan accesibles para cualquiera que lea los registros.",
        "No registrar credenciales ni tokens; enmascarar los datos sensibles.", revision_manual=True),
    "CWE-778": _c(
        "Evento de seguridad sin registro", "Baja",
        "Sin registro de eventos como inicios de sesión fallidos no se pueden detectar ni investigar ataques.",
        "Registrar los eventos de seguridad (autenticación, autorización denegada, cambios críticos) con "
        "usuario, origen y fecha.", revision_manual=True),
    # -------------------------------------------------------------- A10
    "CWE-209": _c(
        "Mensaje de error con información interna", "Media",
        "Las trazas y mensajes de excepción revelan rutas, versiones y consultas útiles para un atacante.",
        "Devolver mensajes genéricos al cliente con un identificador de correlación y registrar el detalle "
        "solo en el servidor."),
    "CWE-755": _c(
        "Manejo inadecuado de excepciones", "Baja",
        "Excepciones ignoradas o genéricas pueden dejar el servicio en un estado inconsistente.",
        "Capturar excepciones específicas, no silenciarlas y responder con un error controlado."),
}

PENDIENTE = {
    "titulo": "Patrón potencialmente inseguro sin categoría determinada",
    "severidad": "Media",
    "justificacion": ("Severidad provisional: el modelo detecta un patrón inseguro pero no puede determinar "
                      "su tipo con confianza suficiente."),
    "recomendacion": ("Revisar manualmente el fragmento. El CWE sugerido indica la debilidad más probable "
                      "según el modelo."),
    "revision_manual": True,
}

TIPOS_CONFIGURACION = {"yml", "properties", "dockerfile", "compose", "pom", "requirements", "package",
                       "openapi"}


def info(cwe):
    return CONOCIMIENTO.get(cwe, PENDIENTE)


def severidad(cwe, tipo_archivo, expuesto_en_endpoint, pendiente=False):
    """Severidad estimada y su justificación a partir del CWE y del contexto del fragmento."""
    datos = PENDIENTE if pendiente else info(cwe)
    nivel = datos["severidad"]
    motivos = [datos["justificacion"]]
    if not pendiente and expuesto_en_endpoint and tipo_archivo not in TIPOS_CONFIGURACION \
            and nivel in ("Baja", "Media"):
        nivel = NIVELES[NIVELES.index(nivel) + 1]
        motivos.append("Se eleva un nivel porque el fragmento define un endpoint REST accesible por red.")
    return nivel, " ".join(motivos)
