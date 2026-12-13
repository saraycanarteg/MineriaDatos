import copy
import os
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routers import productos

cliente = TestClient(app)
INICIALES = copy.deepcopy(productos.productos)
NUEVO = {"nombre": "Audífonos", "precio": 30.5}


@pytest.fixture(autouse=True)
def restaurar_catalogo():
    productos.productos.clear()
    productos.productos.update(copy.deepcopy(INICIALES))


def cabecera(rol):
    datos = {"sub": "ana", "rol": rol, "exp": datetime.now(timezone.utc) + timedelta(minutes=5)}
    return {"Authorization": f"Bearer {jwt.encode(datos, os.environ['JWT_SECRET'], algorithm='HS256')}"}


def test_health():
    assert cliente.get("/health").json() == {"estado": "ok"}


def test_listar_paginado():
    assert [p["id"] for p in cliente.get("/productos", params={"tamano": 2}).json()] == [1, 2]
    assert [p["id"] for p in cliente.get("/productos", params={"tamano": 2, "pagina": 2}).json()] == [3]


def test_filtrar_por_precio():
    respuesta = cliente.get("/productos", params={"precio_min": 20, "precio_max": 100})
    assert [p["nombre"] for p in respuesta.json()] == ["Teclado"]


@pytest.mark.parametrize("parametros", [{"tamano": 101}, {"tamano": 0}, {"pagina": 0}, {"precio_min": -1}])
def test_limites_de_pagina(parametros):
    assert cliente.get("/productos", params=parametros).status_code == 422


def test_obtener_uno_que_no_existe():
    assert cliente.get("/productos/999").status_code == 404


@pytest.mark.parametrize("metodo, ruta", [("POST", "/productos"), ("PUT", "/productos/1"),
                                          ("DELETE", "/productos/1")])
def test_escritura_solo_para_admin(metodo, ruta):
    assert cliente.request(metodo, ruta, json=NUEVO).status_code == 401
    assert cliente.request(metodo, ruta, json=NUEVO, headers=cabecera("cliente")).status_code == 403
    assert productos.productos == INICIALES


def test_admin_crea_reemplaza_y_elimina():
    admin = cabecera("admin")
    creado = cliente.post("/productos", json=NUEVO, headers=admin)
    assert creado.status_code == 201
    ruta = f"/productos/{creado.json()['id']}"
    cambiado = cliente.put(ruta, json={**NUEVO, "precio": 35.0}, headers=admin)
    assert cambiado.json()["precio"] == 35.0
    assert cliente.delete(ruta, headers=admin).status_code == 204
    assert cliente.get(ruta).status_code == 404


@pytest.mark.parametrize("cambios", [{"precio": -1}, {"nombre": ""}, {"id": 50}])
def test_datos_no_validos(cambios):
    respuesta = cliente.post("/productos", json={**NUEVO, **cambios}, headers=cabecera("admin"))
    assert respuesta.status_code == 422
