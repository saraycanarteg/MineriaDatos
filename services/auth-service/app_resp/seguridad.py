"""Hash de contraseñas y tokens JWT de auth-service."""

import os
import secrets
from datetime import datetime, timedelta, timezone
from hashlib import scrypt

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

JWT_SECRET = os.environ["JWT_SECRET"]
ALGORITMO = "HS256"
MINUTOS_EXPIRACION = 30

bearer = HTTPBearer()


def derivar(contrasena: str, sal: bytes) -> bytes:
    # parámetros de scrypt recomendados por OWASP para contraseñas
    return scrypt(contrasena.encode(), salt=sal, n=2**14, r=8, p=5)


def hashear(contrasena: str) -> bytes:
    sal = secrets.token_bytes(16)
    return sal + derivar(contrasena, sal)


def verificar(contrasena: str, hash_guardado: bytes) -> bool:
    return secrets.compare_digest(hash_guardado[16:], derivar(contrasena, hash_guardado[:16]))


def crear_token(usuario: str, rol: str) -> str:
    expira = datetime.now(timezone.utc) + timedelta(minutes=MINUTOS_EXPIRACION)
    return jwt.encode({"sub": usuario, "rol": rol, "exp": expira}, JWT_SECRET, algorithm=ALGORITMO)


def usuario_actual(credenciales: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    try:
        return jwt.decode(credenciales.credentials, JWT_SECRET, algorithms=[ALGORITMO],
                          options={"require": ["sub", "rol", "exp"]})
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token inválido")
