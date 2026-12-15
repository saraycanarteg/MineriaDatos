import os
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from app.seguridad import crear_token, hashear, usuario_actual, verificar

router = APIRouter()
usuarios: dict[str, dict] = {}


class Credenciales(BaseModel):
    # extra="forbid": nadie puede enviar "rol" y registrarse como administrador
    model_config = ConfigDict(extra="forbid")

    usuario: str = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9_.-]+$")
    contrasena: str = Field(min_length=8, max_length=128)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class Usuario(BaseModel):
    usuario: str
    rol: str


def crear_admin_inicial() -> None:
    """El administrador se crea al arrancar con la contraseña del entorno; nunca va en el repo."""
    clave = os.environ.get("ADMIN_CONTRASENA")
    if clave:
        nombre = os.environ.get("ADMIN_USUARIO", "admin")
        usuarios[nombre] = {"hash": hashear(clave), "rol": "admin"}


crear_admin_inicial()


@router.post("/auth/registro", response_model=Usuario, status_code=status.HTTP_201_CREATED)
def registro(datos: Credenciales):
    if datos.usuario in usuarios:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="El usuario ya existe")
    usuarios[datos.usuario] = {"hash": hashear(datos.contrasena), "rol": "cliente"}
    return Usuario(usuario=datos.usuario, rol="cliente")


@router.post("/auth/login", response_model=Token)
def login(datos: Credenciales):
    registro_usuario = usuarios.get(datos.usuario)
    if not registro_usuario or not verificar(datos.contrasena, registro_usuario["hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenciales inválidas")
    return Token(access_token=crear_token(datos.usuario, registro_usuario["rol"]))


@router.get("/auth/me", response_model=Usuario)
def me(usuario: Annotated[dict, Depends(usuario_actual)]):
    return Usuario(usuario=usuario["sub"], rol=usuario["rol"])
