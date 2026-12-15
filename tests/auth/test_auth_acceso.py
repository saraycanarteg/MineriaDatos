"""Autenticación (401) y autorización por función (BFLA) y por objeto (BOLA)."""

import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
import pytest

PROTEGIDAS = [
    ("auth", "GET", "/auth/me"),
    ("productos", "POST", "/productos"),
    ("productos", "PUT", "/productos/1"),
    ("productos", "DELETE", "/productos/1"),
    ("pedidos", "GET", "/pedidos"),
    ("pedidos", "POST", "/pedidos"),
    ("pedidos", "GET", "/pedidos/1"),
]
SOLO_ADMIN = [(metodo, ruta) for servicio, metodo, ruta in PROTEGIDAS if servicio == "productos"]


def token(secreto, minutos):
    datos = {"sub": "admin", "rol": "admin", "exp": datetime.now(timezone.utc) + timedelta(minutes=minutos)}
    return {"Authorization": f"Bearer {jwt.encode(datos, secreto, algorithm='HS256')}"}


@pytest.mark.parametrize("servicio, metodo, ruta", PROTEGIDAS)
def test_401_sin_token(request, servicio, metodo, ruta):
    assert request.getfixturevalue(servicio).request(metodo, ruta).status_code == 401


@pytest.mark.parametrize("servicio, metodo, ruta", PROTEGIDAS)
def test_401_con_firma_no_valida(request, servicio, metodo, ruta):
    falsa = token(secrets.token_hex(32), 5)
    assert request.getfixturevalue(servicio).request(metodo, ruta, headers=falsa).status_code == 401


@pytest.mark.parametrize("servicio, metodo, ruta", PROTEGIDAS)
def test_401_con_token_expirado(request, servicio, metodo, ruta):
    vencido = token(os.environ["JWT_SECRET"], -1)
    assert request.getfixturevalue(servicio).request(metodo, ruta, headers=vencido).status_code == 401


@pytest.mark.parametrize("metodo, ruta", SOLO_ADMIN)
def test_403_un_cliente_no_administra_el_catalogo(productos, cliente, metodo, ruta):
    antes = productos.get("/productos").json()
    respuesta = productos.request(metodo, ruta, json={"nombre": "x", "precio": 1}, headers=cliente)
    assert respuesta.status_code == 403
    assert productos.get("/productos").json() == antes


def test_nadie_se_registra_como_administrador(auth):
    datos = {"usuario": f"u-{secrets.token_hex(6)}", "contrasena": secrets.token_urlsafe(12), "rol": "admin"}
    assert auth.post("/auth/registro", json=datos).status_code == 422


def test_bola_un_usuario_no_ve_el_pedido_de_otro(nuevo_cliente, pedidos):
    ana, luis = nuevo_cliente(), nuevo_cliente()
    pedido = pedidos.post("/pedidos", json={"producto_id": 1, "cantidad": 1}, headers=ana).json()

    assert pedidos.get(f"/pedidos/{pedido['id']}", headers=ana).status_code == 200
    assert pedidos.get(f"/pedidos/{pedido['id']}", headers=luis).status_code == 404
    assert pedidos.get("/pedidos", headers=luis).json() == []
