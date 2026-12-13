import os
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routers import pedidos

cliente = TestClient(app)


@pytest.fixture(autouse=True)
def catalogo(monkeypatch):
    """Sustituye a productos-service: la prueba unitaria no usa la red."""
    pedidos.pedidos.clear()

    def responder(url, timeout):
        if url.endswith("/productos/1"):
            return httpx.Response(200, json={"id": 1, "nombre": "Teclado", "precio": 25.0})
        return httpx.Response(404)

    monkeypatch.setattr(pedidos.httpx, "get", responder)


def cabecera(usuario):
    datos = {"sub": usuario, "rol": "cliente", "exp": datetime.now(timezone.utc) + timedelta(minutes=5)}
    return {"Authorization": f"Bearer {jwt.encode(datos, os.environ['JWT_SECRET'], algorithm='HS256')}"}


def crear(usuario="ana", **datos):
    return cliente.post("/pedidos", json={"producto_id": 1, "cantidad": 2, **datos}, headers=cabecera(usuario))


def test_health():
    assert cliente.get("/health").json() == {"estado": "ok"}


def test_crear_calcula_el_total_con_el_precio_del_catalogo():
    respuesta = crear()
    assert respuesta.status_code == 201
    assert respuesta.json()["total"] == 50.0
    assert respuesta.json()["dueno"] == "ana"


@pytest.mark.parametrize("datos", [{"cantidad": 0}, {"cantidad": 51}, {"total": 1}, {"dueno": "luis"},
                                   {"producto_id": 999}])
def test_pedido_no_valido(datos):
    assert crear(**datos).status_code == 422
    assert pedidos.pedidos == {}


def test_catalogo_caido(monkeypatch):
    def fallar(url, timeout):
        raise httpx.ConnectError("sin conexión")

    monkeypatch.setattr(pedidos.httpx, "get", fallar)
    assert crear().status_code == 503


def test_cada_usuario_solo_ve_sus_pedidos():
    pedido = crear("ana").json()
    assert cliente.get("/pedidos", headers=cabecera("ana")).json() == [pedido]
    assert cliente.get("/pedidos", headers=cabecera("luis")).json() == []
    assert cliente.get(f"/pedidos/{pedido['id']}", headers=cabecera("ana")).status_code == 200
    assert cliente.get(f"/pedidos/{pedido['id']}", headers=cabecera("luis")).status_code == 404


def test_sin_token():
    assert cliente.get("/pedidos").status_code == 401
    assert cliente.post("/pedidos", json={"producto_id": 1, "cantidad": 1}).status_code == 401
