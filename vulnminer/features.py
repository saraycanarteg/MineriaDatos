"""
Fase 3 (Modify): limpieza, tokenización y extracción de características.

Este módulo se usa tanto al preparar los datos de entrenamiento como, más
adelante, dentro de la herramienta CLI. Por eso todo el preprocesamiento vive
aquí y no en los notebooks: el pipeline serializado depende de estas funciones
y debe poder reconstruirse igual al analizar un proyecto nuevo.

La representación final de cada fragmento combina tres bloques:

  * TF-IDF sobre tokens de código (identificadores partidos en subpalabras,
    literales y algunos operadores relevantes).
  * Indicadores de seguridad: conteos de patrones asociados a las
    características sugeridas en el enunciado (consultas dinámicas, uso de
    criptografía, autenticación, validación, manejo de excepciones, etc.).
    No asignan ninguna categoría por sí mismos; son variables de entrada
    que el modelo pondera durante el entrenamiento. El bloque completo se
    multiplica por PESO_INDICADORES para que no quede ahogado por TF-IDF.
  * El tipo de archivo (java, python, typescript, javascript, yml, openapi,
    dockerfile...) codificado one-hot.
"""

import re

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import MaxAbsScaler, OneHotEncoder

# ---------------------------------------------------------------------------
# Limpieza
# ---------------------------------------------------------------------------

ESTILO_COMENTARIOS = {
    "java": ("//", ("/*", "*/")),
    "python": ("#", None),
    "typescript": ("//", ("/*", "*/")),
    "javascript": ("//", ("/*", "*/")),
    "yml": ("#", None),
    "openapi": ("#", None),
    "compose": ("#", None),
    "properties": ("#", None),
    "dockerfile": ("#", None),
    "requirements": ("#", None),
    "pom": (None, ("<!--", "-->")),
    "package": (None, None),
}
# Lenguajes cuyo texto se recorre carácter a carácter para no confundir un
# comentario con el contenido de una cadena (por ejemplo, "http://...").
LENGUAJES_CODIGO = {"java", "python", "typescript", "javascript"}

# Los casos de OWASP Benchmark incluyen en rutas y nombres de plantilla el
# nombre de la categoría (p. ej. "/sqli-00/BenchmarkTest00012"). Si se dejan,
# el modelo aprende a leer la etiqueta en lugar del patrón de código.
_FUGA_CATEGORIA = re.compile(
    r"\b(cmdi|crypto|hash|ldapi|pathtraver|securecookie|sqli|trustbound|weakrand|"
    r"xpathi|xss|codeinj|deserialization|redirect|xxe)-\d{2}\b")
_ID_BENCHMARK = re.compile(r"BenchmarkTest\d{5}")

# Benchmark usa cadenas de relleno en las ramas de código muerto que deciden si
# un caso es vulnerable ("This_should_always_happen", "bobs_your_uncle"...).
# Su presencia se correlaciona con la etiqueta pero no tiene relación con la
# seguridad, así que se sustituyen por un literal neutro.
_RELLENO_BENCHMARK = re.compile(
    r"([\"'])(?:This_should_always_happen|This should never happen|safe!|safe|moresafe|alsosafe|"
    r"a_Value|another_Value|bob's your uncle|bobs_your_uncle|barbarians_at_the_gate|"
    r"snapes on a plane|bob|no pickles to be seen here|Unpickling failed!)\1")
# Mensajes de respuesta que repiten literalmente la etiqueta del caso
_MENSAJE_ETIQUETA = re.compile(r"secure flag set to:? (?:true|false)")
_DOCSTRING_INICIAL = re.compile(r'^\s*(\'\'\'|""")[\s\S]*?\1', re.MULTILINE)


def _quitar_comentarios(texto, linea, bloque, comillas="\"'"):
    """Elimina comentarios respetando el contenido de las cadenas de texto."""
    salida = []
    i, n = 0, len(texto)
    comilla = None
    while i < n:
        c = texto[i]
        if comilla:
            salida.append(c)
            if c == "\\" and i + 1 < n:
                salida.append(texto[i + 1])
                i += 2
                continue
            if c == comilla:
                comilla = None
            i += 1
            continue
        if bloque and texto.startswith(bloque[0], i):
            fin = texto.find(bloque[1], i + len(bloque[0]))
            i = n if fin == -1 else fin + len(bloque[1])
            continue
        if linea and texto.startswith(linea, i):
            fin = texto.find("\n", i)
            i = n if fin == -1 else fin
            continue
        triple = texto[i:i + 3]
        if triple in ('"""', "'''"):
            fin = texto.find(triple, i + 3)
            fin = n if fin == -1 else fin + 3
            salida.append(texto[i:fin])
            i = fin
            continue
        if c in comillas:
            comilla = c
        salida.append(c)
        i += 1
    return "".join(salida)


def limpiar_codigo(codigo, tipo_archivo):
    """Quita comentarios, metadatos que filtran la etiqueta y espacios redundantes."""
    texto = codigo.replace("\r\n", "\n").replace("\t", "    ")
    if tipo_archivo == "python":
        texto = _DOCSTRING_INICIAL.sub("", texto, count=1)
    linea, bloque = ESTILO_COMENTARIOS.get(tipo_archivo, ("#", None))
    # en YAML, properties y Dockerfile un apóstrofo suele ser texto libre, no una cadena
    if tipo_archivo in LENGUAJES_CODIGO:
        # en TypeScript y JavaScript la comilla invertida delimita plantillas de texto
        comillas = "\"'`" if tipo_archivo in ("typescript", "javascript") else "\"'"
        texto = _quitar_comentarios(texto, linea, bloque, comillas)
    else:
        if bloque:
            texto = re.sub(re.escape(bloque[0]) + r"[\s\S]*?" + re.escape(bloque[1]), "", texto)
        if linea:
            texto = re.sub(r"(^|\s)" + re.escape(linea) + r".*$", r"\1", texto, flags=re.MULTILINE)
    texto = _FUGA_CATEGORIA.sub("test-00", texto)
    texto = _ID_BENCHMARK.sub("BenchmarkTest", texto)
    texto = _RELLENO_BENCHMARK.sub('"CONST"', texto)
    texto = _MENSAJE_ETIQUETA.sub("secure flag set", texto)
    lineas = [l.rstrip() for l in texto.split("\n")]
    texto = re.sub(r"\n{3,}", "\n\n", "\n".join(lineas)).strip()
    return texto + "\n"


# ---------------------------------------------------------------------------
# Tokenización
# ---------------------------------------------------------------------------

_TOKEN = re.compile(
    r"\d+(?:\.\d+)+"           # versiones: 2.14.1
    r"|[A-Za-z_][A-Za-z0-9_]*"  # identificadores y palabras clave
    r"|\d+"                     # números
    r"|\$\{|[+*?%!]"            # operadores con significado para seguridad
)
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def tokenizar_codigo(texto):
    """
    Convierte código en una lista de tokens.

    Los identificadores compuestos se conservan completos y además se parten en
    subpalabras (executeQuery -> executequery, execute, query), lo que permite
    que el modelo relacione nombres distintos que comparten significado.
    Los números sueltos se reemplazan por NUM; las versiones se conservan
    porque en archivos de dependencias son la información relevante.
    """
    tokens = []
    for t in _TOKEN.findall(texto):
        if t[0].isdigit():
            tokens.append("VER_" + t.replace(".", "_") if "." in t else "NUM")
        elif t[0].isalpha() or t[0] == "_":
            base = t.lower()
            tokens.append(base)
            partes = [p.lower() for p in _CAMEL.findall(t.replace("_", " ")) if len(p) > 1]
            if len(partes) > 1:
                tokens.extend(partes)
        else:
            tokens.append(t)
    return tokens


# ---------------------------------------------------------------------------
# Indicadores de seguridad
# ---------------------------------------------------------------------------

def _r(patron, flags=re.IGNORECASE):
    return re.compile(patron, flags)


INDICADORES = {
    # consultas a base de datos
    "sql_dinamico": _r(r"(select|insert|update|delete)\b[^;\n]*[\"'`]\s*(\+|%|\.format)"
                       r"|f\"[^\"\n]*\b(select|insert|update|delete)\b[^\"\n]*\{"
                       r"|f'[^'\n]*\b(select|insert|update|delete)\b[^'\n]*\{"
                       r"|`[^`]*\b(select|insert|update|delete)\b[^`]*\$\{"
                       r"|\.(where|andwhere|orwhere|having|orderby|whereraw)\s*\(\s*`[^`]*\$\{"
                       r"|\.(where|andwhere|orwhere|having|whereraw)\s*\(\s*[\"'][^\"'\n]*[\"']\s*\+"),
    "sql_parametrizado": _r(r"preparestatement|\bset(string|int|long)\s*\(|"
                            r"execute\s*\([^)]*,\s*[\(\[]|\.setparameter\s*\(|\.bindparams?\s*\("),
    # marcadores de parámetro (?, :param, %s, $1) dentro de la consulta, seguidos de los valores
    "sql_placeholder": _r(r"(where|values|set|and|or|like)\b[^\"'`\n]*(=\s*\?|\(\s*\?|%s|:\w+|\$\d+)[^\"'`\n]*"
                          r"[\"'`]\s*[,)]"),
    # ejecución de comandos y código
    "ejecucion_comandos": _r(r"runtime\.getruntime\(\)|processbuilder|subprocess\.|os\.system|os\.popen|"
                             r"child_process|\bexecsync\s*\(|\bspawn(sync)?\s*\("),
    "shell_activado": _r(r"shell\s*[:=]\s*true|[\"'](/bin/)?(ba)?sh[\"']\s*,\s*[\"']-c[\"']"),
    "comando_sin_shell": _r(r"subprocess\.\w+\(\s*\[|processbuilder\(\s*(list\.of\(\s*)?\"(?!(/bin/)?(ba)?sh\")|"
                            r"exec\(\s*new\s+string\[\]|\bexecfile(sync)?\s*\(|"
                            r"spawn(sync)?\s*\(\s*[\"'`][\w./-]+[\"'`]\s*,\s*\["),
    "evaluacion_dinamica": _r(r"\beval\s*\(|\bexec\s*\(|scriptengine|new\s+function\s*\(|\bvm\.run\w*\s*\(|"
                              r"parseexpression\s*\("),
    "deserializacion": _r(r"objectinputstream|readobject\s*\(|pickle\.loads?|yaml\.load\s*\(|jsonpickle|"
                          r"marshal\.loads|node-serialize|\bunserialize\s*\(|enabledefaulttyping|"
                          r"activatedefaulttyping"),
    "parser_xml": _r(r"documentbuilder|saxparser|xmlinputfactory|etree|lxml|xpath|xml2js|libxmljs|domparser"),
    "xml_seguro": _r(r"disallow-doctype-decl|external-general-entities|setexpandentityreferences\(\s*false|"
                     r"resolve_entities\s*=\s*false|defusedxml|feature_secure_processing|noent\s*:\s*false"),
    # criptografía y aleatoriedad
    "cripto_debil": _r(r"[\"'`](md5|md4|sha-?1|des|desede|rc4)[\"'`/]|hashlib\.(md5|sha1)|"
                       r"/ecb/|\bdes\.new|arc4|[\"'`](des-ede3?(-cbc)?|des-cbc|aes-\d+-ecb|bf-cbc)[\"'`]"),
    "cripto_fuerte": _r(r"sha-?256|sha-?512|aes/gcm|bcrypt|pbkdf2|argon2|scrypt|hmacshakeyfor|"
                        r"aes-256-gcm|chacha20|passwordencoder|passlib|hashpw"),
    "aleatorio_inseguro": _r(r"new\s+(java\.util\.)?random\s*\(|math\.random|"
                             r"\brandom\.(random|randint|choice|getrandbits|uniform)"),
    "aleatorio_seguro": _r(r"securerandom|\bsecrets\.|os\.urandom|randombytes|randomuuid|getrandomvalues|"
                           r"crypto\.randomint"),
    # cookies y sesión
    "cookies": _r(r"addcookie|set_cookie|new\s+cookie\s*\(|res\.cookie\s*\(|responsecookie\.from"),
    "cookie_segura": _r(r"setsecure\s*\(\s*true|\bsecure\s*[:=]\s*true|\.secure\s*\(\s*true"),
    "cookie_no_segura": _r(r"setsecure\s*\(\s*false|\bsecure\s*[:=]\s*false|\.secure\s*\(\s*false"),
    # autenticación, autorización y tokens
    "control_roles": _r(r"@preauthorize|@secured|@rolesallowed|hasrole|hasauthority|"
                        r"require_role|role\s*[!=]=|role_\w+|@roles\(|rolesguard|requireroles?\s*\(|"
                        r"roles\.includes\s*\("),
    "usuario_autenticado": _r(r"@authenticationprincipal|\bprincipal\b|authentication\b|"
                              r"get_current_user|current_user|req\.user|request\.user|@currentuser|@user\(\)"),
    "guardia_autenticacion": _r(r"@useguards\s*\(|authguard|passport\.authenticate|app_guard|"
                                r"\brequireauth\b|\bverifytoken\s*[,)]|\bauthenticate\s*[,)]|"
                                r"\.authenticated\(\)"),
    "verificacion_propietario": _r(r"owner\w*\s*(==|!=|\.equals)|\.equals\([^)]*owner|"
                                   r"findby\w*owner|owner_id\s*==|"
                                   r"(owner_?id|user_?id)\s*:\s*(req\.user|request\.user|user|currentuser)\b"),
    "uso_jwt": _r(r"\bjwt\b|jwts\.|bearer|jsonwebtoken|jwtservice|jwtmodule"),
    "jwt_sin_verificar": _r(r"verify_signature[\"']?\s*:\s*false|parseclaimsjwt|"
                            r"base64\.geturldecoder\(\)\.decode\(token|"
                            r"\bjwt(service)?\.decode\(\s*[\w.\[\]]+\s*\)|ignoreexpiration\s*:\s*true"),
    "jwt_verificado": _r(r"algorithms\s*[=:]\s*\[|parseclaimsjws|verifywith|setsigningkey|"
                         r"\bjwt\.verify\s*\(|jwtservice\.verify(async)?\s*\("),
    # credencial literal: un valor entre comillas, o un valor sin comillas que ocupa el
    # resto de la línea (YAML, properties). Así no se confunde con una llamada a función
    # (hash_password(...)), un atributo (process.env.X), una variable seguida de coma
    # ni un tipo de TypeScript (password: string).
    "credencial_literal": _r(r"(password|passwd|secret|api[_-]?key|token|access[_-]?key)\w*[\"']?[ \t]*[:=][ \t]*"
                             r"(?:[\"'`](?!\$\{)[^\"'`\s]{4,}[\"'`]|"
                             r"(?!(?:string|number|boolean|any|true|false|null|none|undefined)\b)"
                             r"[A-Za-z0-9!@#\-_]{4,}(?=[ \t]*$))", re.IGNORECASE | re.MULTILINE),
    "variable_entorno": _r(r"os\.environ|getenv|(?-i:\$\{[A-Z][A-Z0-9_]*(:[^}]*)?\})|@value\(|"
                           r"process\.env|configservice"),
    "limite_intentos": _r(r"limiter|ratelimit|rate-limit|throttl|too_many_requests|isblocked|attempts"),
    # validación de entradas
    "validacion_entrada": _r(r"@valid\b|@validated|@max\(|@min\(|@size\(|@pattern\(|"
                             r"query\([^)]*\b(le|ge)=|basemodel|field\(|extra\s*=\s*[\"']forbid|"
                             r"encodefor\w+|escape\w*\(|"
                             r"@is(string|int|email|uuid|enum|numeric|alphanumeric|positive|notempty|url|"
                             r"boolean|in|array|date\w*)\b|@maxlength\(|@minlength\(|@matches\(|"
                             r"validationpipe|parse(int|uuid)pipe|whitelist\s*:\s*true|forbidnonwhitelisted|"
                             r"\bjoi\.|\bz\.(object|string|number)"),
    "validacion_tipo": _r(r"ipaddress\.ip_\w+|uuid\.uuid\(|uuid\.fromstring|re\.fullmatch|inetaddress|"
                          r"\bisip\w*\s*\(|number\.isinteger|"
                          r"(\.matches|pattern\.compile|\.test|re\.match)\(\s*[r\"'`/]*\^"),
    "entrada_usuario": _r(r"getparameter|getheader|getcookies|request\.(args|form|cookies|"
                          r"headers|json|values)|@requestparam|@requestbody|@pathvariable|"
                          r"@(param|query|body|headers?)\(|req\.(params|query|body|headers|cookies)"),
    # endpoints REST y llamadas externas
    "endpoints": _r(r"@(get|post|put|delete|patch|request)mapping|@webservlet|"
                    r"@(app|router)\.(get|post|put|delete|patch|route)|"
                    r"@(get|post|put|delete|patch|all)\(|"
                    r"(?<!@)\b(app|router)\.(get|post|put|delete|patch|all)\s*\(\s*[\"'`]"),
    "parametro_ruta": _r(r"(?<!\$)\{\w+\}|/:\w+|[\"'`]:\w+[\"'`]"),
    "peticion_saliente": _r(r"resttemplate|webclient|httpurlconnection|openstream|"
                            r"requests\.(get|post|put)|httpx\.|urlopen|axios|\bfetch\s*\(|"
                            r"httpservice|\bgot\s*\(|https?\.get\s*\("),
    "acceso_archivo": _r(r"files\.(read|write|newinputstream|newbufferedreader|copy)\w*|"
                         r"new\s+file(inputstream|reader|outputstream|writer)?\s*\(|fileresponse|sendfile|"
                         r"fs\.(read|write|createreadstream|createwritestream)\w*|\bopen\s*\(|"
                         r"send_file|send_from_directory|readallbytes"),
    "ruta_normalizada": _r(r"\.normalize\s*\(\s*\)|getcanonical(path|file)|realpath|is_relative_to|"
                           r"commonpath|\bbasename\s*\(|safe_join|"
                           r"\.startswith\s*\(\s*\w*(dir|root|base|path)\w*\s*[)+]"),
    "validacion_url": _r(r"urlparse|gethost\(\)|\.hostname|allowed_?\w*(hosts|redirects|urls|domains)|"
                         r"allowlist|whitelist|new\s+url\s*\(|startswith\s*\(\s*[\"']//?[\"']\s*\)"),
    "redireccion": _r(r"sendredirect|redirect\s*\(|[\"']redirect:"),
    # asignación de atributos y paginación
    "asignacion_dinamica": _r(r"setattr\s*\(|__dict__\.update|beanwrapper|"
                              r"setpropertyvalue|\(\*\*\w+\)|object\.assign\s*\(|"
                              r"\.\.\.\s*(req\.body|body|dto|data|payload|changes)\b|"
                              r"\.(save|create|insert|update|merge)\s*\([^)]*\breq\.body\b|"
                              r"updatevalue\s*\("),
    "consulta_completa": _r(r"findall\s*\(\s*\)|\.all\s*\(\s*\)|\.find\(\s*(\{\s*\})?\s*\)|\.findmany\(\s*\)"),
    "paginacion": _r(r"pagerequest|pageable|\blimit\b|\boffset\b|\btake\b|\bskip\b"),
    "limite_maximo": _r(r"math\.min|\bmin\s*\(|\ble\s*=|@max\(|max_\w+"),
    # excepciones y registro
    "bloques_excepcion": _r(r"\bcatch\s*[\({]|\bexcept\b"),
    "excepcion_expuesta": _r(r"printstacktrace|getstacktrace|traceback\.|str\(e\w*\)|"
                             r"\{e!r\}|e\.tostring\(\)|ex\.getmessage\(\)|"
                             r"\b(err|error|e|ex|exception)\.stack\b|\b(err|error|exception)\.message\b"),
    "excepcion_silenciada": _r(r"catch\s*(\([^)]*\))?\s*\{\s*\}|except[^:\n]*:\s*\n\s*pass\b|"
                               r"\.catch\(\s*\(\s*\w*\s*\)\s*=>\s*\{\s*\}\s*\)"),
    "registro_eventos": _r(r"\blog\.|logger\.|logging\.|audit\.|console\.(log|info|warn|error)\s*\("),
    "registro_concatenado": _r(r"(log|logger|audit|console)\.\w+\(\s*(f[\"']|`[^`\n]*\$\{|"
                               r"[^)]*[\"'`]\s*\+)"),
    "registro_sensible": _r(r"(log|logger|console)\.\w+\([^)]*password"),
    # archivos de configuración y contenedores
    "modo_debug": _r(r"debug\s*[:=]\s*(true|1)|debug=true|reload\s*=\s*true|--reload"),
    "cors_abierto": _r(r"allow_origins\s*=\s*\[\s*[\"']\*|allowedorigin\w*\(\s*[\"']\*|"
                       r"allowed-origins\s*[:=]\s*[\"']?\*|enablecors\(\s*\)|\bcors\(\s*\)|"
                       r"origin\s*:\s*(true|[\"'`]\*[\"'`])|access-control-allow-origin[\"'`]?\s*,\s*[\"'`]\*"),
    "exposicion_diagnostico": _r(r"include:\s*[\"']?\*|include-stacktrace:\s*always|"
                                 r"h2\.console\.enabled=true|show-values:\s*always|show-sql=true"),
    "contenedor_privilegiado": _r(r"privileged:\s*true|user\s+root|docker\.sock"),
    "imagen_sin_version": _r(r"(from|image:)\s*[\w./-]+:latest"),
    "endurecimiento_contenedor": _r(r"^user\s+(?!root)\w+|no-new-privileges|read_only:\s*true",
                                    re.IGNORECASE | re.MULTILINE),
    "dependencias_declaradas": _r(r"<dependency>|^[\w.-]+==|^\s*[\"'][@\w./-]+[\"']\s*:\s*[\"'][\^~]?\d+\.\d+",
                                  re.IGNORECASE | re.MULTILINE),
    # definiciones de API (OpenAPI / Swagger)
    "api_esquema_seguridad": _r(r"securityschemes|[\"']?security[\"']?\s*:\s*\n?\s*-"),
    "api_seguridad_vacia": _r(r"[\"']?security[\"']?\s*:\s*\[\s*\]"),
    "api_scopes": _r(r"(oauth2|bearer\w*|jwt\w*|apikey\w*|openid\w*)[\"']?\s*:\s*\[\s*[\"']?[\w:.-]+"),
    "api_servidor_http": _r(r"url[\"']?\s*:\s*[\"']?http://(?!localhost|127\.0\.0\.1)|"
                            r"schemes[\"']?\s*:\s*\[[^\]]*[\"']?http[\"']?\s*[,\]]|"
                            r"schemes\s*:\s*\n(\s*-\s*\w+\n)*\s*-\s*http\s*$", re.IGNORECASE | re.MULTILINE),
    "api_esquema_texto": _r(r"[\"']?type[\"']?\s*:\s*[\"']?(string|array)\b"),
    "api_limite_esquema": _r(r"maxlength|maxitems|maxproperties|[\"']?maximum[\"']?\s*:"),
    "api_propiedades_abiertas": _r(r"additionalproperties[\"']?\s*:\s*true"),
    "api_propiedades_protegidas": _r(r"additionalproperties[\"']?\s*:\s*false|readonly[\"']?\s*:\s*true"),
    "ruta_administrativa": _r(r"/admin\b|/internal\b|/management\b"),
}

# La longitud del fragmento no se incluye: en el dataset delata la fuente
# (Benchmark Java es mucho más largo que los casos controlados) y, dentro de los
# casos controlados, la versión corregida suele tener unas líneas más que la
# vulnerable. Usarla enseñaría al modelo que "más largo = más seguro".
NOMBRES_INDICADORES = list(INDICADORES)


def extraer_indicadores(texto):
    return [len(p.findall(texto)) for p in INDICADORES.values()]


class ExtractorIndicadores(BaseEstimator, TransformerMixin):
    """Transformador de scikit-learn que calcula los indicadores de seguridad."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        serie = X.iloc[:, 0] if isinstance(X, pd.DataFrame) else pd.Series(np.ravel(X))
        return np.array([extraer_indicadores(t) for t in serie], dtype=float)

    def get_feature_names_out(self, input_features=None):
        return np.array(NOMBRES_INDICADORES, dtype=object)


# ---------------------------------------------------------------------------
# Pipeline de preprocesamiento
# ---------------------------------------------------------------------------

# Peso del bloque de indicadores frente a los términos TF-IDF. Con peso 1, los
# miles de términos dominan y el modelo aprende vocabulario del framework en
# lugar de patrones de seguridad. La Tarea 1 (explicaciones LIME) eligió w = 4
# con validación cruzada agrupada, y scripts/entrenar.py vuelve a comparar
# w = 1, 2, 4, 8 con el dataset actual. Multiplicar una columna por w equivale
# a regularizar su coeficiente w² veces menos en la regresión logística; los
# árboles de Random Forest no cambian, porque sus cortes no dependen de la escala.
PESO_INDICADORES = 4


def construir_preprocesador(max_features=5000, min_df=2, peso_indicadores=PESO_INDICADORES):
    """
    ColumnTransformer que recibe un DataFrame con las columnas
    'codigo_limpio' y 'tipo_archivo' y devuelve una matriz dispersa.
    Se ajusta únicamente con la partición de entrenamiento. El peso de los
    indicadores queda guardado en el propio preprocesador, así que la
    herramienta CLI lo aplica igual que en el entrenamiento.
    """
    tfidf = TfidfVectorizer(tokenizer=tokenizar_codigo, lowercase=False, token_pattern=None,
                            ngram_range=(1, 2), min_df=min_df, max_features=max_features,
                            sublinear_tf=True)
    indicadores = Pipeline([("extraer", ExtractorIndicadores()), ("escalar", MaxAbsScaler())])
    return ColumnTransformer([
        ("tfidf", tfidf, "codigo_limpio"),
        ("ind", indicadores, ["codigo_limpio"]),
        ("tipo", OneHotEncoder(handle_unknown="ignore"), ["tipo_archivo"]),
    ], sparse_threshold=1.0, transformer_weights={"ind": peso_indicadores})
