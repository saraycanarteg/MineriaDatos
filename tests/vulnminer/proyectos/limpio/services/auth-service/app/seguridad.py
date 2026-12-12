import os
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from passlib.context import CryptContext

JWT_SECRET = os.environ["JWT_SECRET"]
ALGORITMO = "HS256"
MINUTOS_EXPIRACION = 30

contexto_hash = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer = HTTPBearer()


def hashear(contrasena: str) -> str:
    return contexto_hash.hash(contrasena)


def verificar(contrasena: str, hash_guardado: str) -> bool:
    return contexto_hash.verify(contrasena, hash_guardado)


def crear_token(usuario: str, rol: str) -> str:
    expira = datetime.now(timezone.utc) + timedelta(minutes=MINUTOS_EXPIRACION)
    return jwt.encode({"sub": usuario, "rol": rol, "exp": expira}, JWT_SECRET, algorithm=ALGORITMO)


def usuario_actual(credenciales: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    try:
        return jwt.decode(credenciales.credentials, JWT_SECRET, algorithms=[ALGORITMO])
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token inválido")
