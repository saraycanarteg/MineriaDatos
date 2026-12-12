from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.seguridad import crear_token, hashear, usuario_actual, verificar

router = APIRouter()
usuarios: dict[str, dict] = {}


class Credenciales(BaseModel):
    usuario: str = Field(min_length=3, max_length=50)
    contrasena: str = Field(min_length=8, max_length=128)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"



@router.post("/auth/registro", status_code=status.HTTP_201_CREATED)
def registro(datos: Credenciales):
    if datos.usuario in usuarios:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="El usuario ya existe")
    usuarios[datos.usuario] = {"hash": hashear(datos.contrasena), "rol": "cliente"}
    return {"usuario": datos.usuario, "rol": "cliente"}


@router.post("/auth/login", response_model=Token)
def login(datos: Credenciales):
    registro_usuario = usuarios.get(datos.usuario)
    if not registro_usuario or not verificar(datos.contrasena, registro_usuario["hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenciales inválidas")
    return Token(access_token=crear_token(datos.usuario, registro_usuario["rol"]))


@router.get("/auth/me")
def me(usuario: dict = Depends(usuario_actual)):
    return {"usuario": usuario["sub"], "rol": usuario["rol"]}
