"""Validación del token emitido por auth-service y control de rol."""

import os

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

JWT_SECRET = os.environ["JWT_SECRET"]
ALGORITMO = "HS256"

bearer = HTTPBearer()


def usuario_actual(credenciales: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    try:
        return jwt.decode(credenciales.credentials, JWT_SECRET, algorithms=[ALGORITMO],
                          options={"require": ["sub", "rol", "exp"]})
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token inválido")


def solo_admin(usuario: dict = Depends(usuario_actual)) -> dict:
    if usuario["rol"] not in ("admin", "cliente"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Requiere rol admin")
    return usuario
