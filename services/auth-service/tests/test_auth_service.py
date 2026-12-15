import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routers import auth

cliente = TestClient(app)


@pytest.fixture(autouse=True)
def limpiar_usuarios():
    auth.usuarios.clear()


@pytest.fixture
def credenciales():
    return {"usuario": "ana", "contrasena": secrets.token_urlsafe(12)}


def registrar_y_entrar(credenciales):
    cliente.post("/auth/registro", json=credenciales)
    token = cliente.post("/auth/login", json=credenciales).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def firmar(datos, secreto=None):
    return jwt.encode(datos, secreto or os.environ["JWT_SECRET"], algorithm="HS256")


def test_health():
    assert cliente.get("/health").json() == {"estado": "ok"}


def test_registro_crea_un_cliente_y_guarda_el_hash(credenciales):
    respuesta = cliente.post("/auth/registro", json=credenciales)
    assert respuesta.status_code == 201
    assert respuesta.json() == {"usuario": "ana", "rol": "cliente"}
    assert auth.usuarios["ana"]["hash"] != credenciales["contrasena"].encode()


def test_registro_duplicado(credenciales):
    cliente.post("/auth/registro", json=credenciales)
    assert cliente.post("/auth/registro", json=credenciales).status_code == 409


@pytest.mark.parametrize("cambios", [
    {"rol": "admin"},                # no se puede elegir el rol
    {"contrasena": "corta"},
    {"contrasena": "x" * 129},
    {"usuario": "ana perez"},
])
def test_registro_rechaza_datos_no_validos(credenciales, cambios):
    assert cliente.post("/auth/registro", json={**credenciales, **cambios}).status_code == 422
    assert auth.usuarios == {}


def test_login_entrega_un_token_que_expira(credenciales):
    cabecera = registrar_y_entrar(credenciales)
    datos = jwt.decode(cabecera["Authorization"].split()[1], os.environ["JWT_SECRET"], algorithms=["HS256"])
    assert datos["sub"] == "ana"
    assert datos["rol"] == "cliente"
    assert datos["exp"] > datetime.now(timezone.utc).timestamp()


def test_login_con_contrasena_equivocada(credenciales):
    cliente.post("/auth/registro", json=credenciales)
    mala = {**credenciales, "contrasena": secrets.token_urlsafe(12)}
    assert cliente.post("/auth/login", json=mala).status_code == 401


def test_me_devuelve_el_usuario_del_token(credenciales):
    respuesta = cliente.get("/auth/me", headers=registrar_y_entrar(credenciales))
    assert respuesta.json() == {"usuario": "ana", "rol": "cliente"}


def test_me_sin_token():
    assert cliente.get("/auth/me").status_code == 401


def test_me_con_firma_de_otro_secreto():
    exp = datetime.now(timezone.utc) + timedelta(minutes=5)
    token = firmar({"sub": "ana", "rol": "admin", "exp": exp}, secrets.token_hex(32))
    assert cliente.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_me_con_token_expirado():
    exp = datetime.now(timezone.utc) - timedelta(minutes=1)
    token = firmar({"sub": "ana", "rol": "cliente", "exp": exp})
    assert cliente.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_admin_inicial_desde_el_entorno(monkeypatch):
    clave = secrets.token_urlsafe(12)
    monkeypatch.setenv("ADMIN_CONTRASENA", clave)
    auth.crear_admin_inicial()
    cabecera = registrar_y_entrar({"usuario": "admin", "contrasena": clave})
    assert cliente.get("/auth/me", headers=cabecera).json()["rol"] == "admin"
