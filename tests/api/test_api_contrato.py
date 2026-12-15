"""Contrato HTTP: códigos de estado, validación de entrada y paginación."""

import pytest


@pytest.mark.parametrize("servicio, rutas", [
    ("auth", {"/auth/registro", "/auth/login", "/auth/me"}),
    ("productos", {"/productos", "/productos/{producto_id}"}),
    ("pedidos", {"/pedidos", "/pedidos/{pedido_id}"}),
])
def test_salud_y_rutas_publicadas(request, servicio, rutas):
    api = request.getfixturevalue(servicio)
    assert api.get("/health").json() == {"estado": "ok"}
    assert rutas <= set(api.get("/openapi.json").json()["paths"])


def test_paginacion_del_catalogo(productos, producto_nuevo):
    primera = productos.get("/productos", params={"tamano": 1})
    segunda = productos.get("/productos", params={"tamano": 1, "pagina": 2})
    assert primera.status_code == segunda.status_code == 200
    assert len(primera.json()) == len(segunda.json()) == 1
    assert primera.json() != segunda.json()


@pytest.mark.parametrize("parametros", [{"tamano": 101}, {"tamano": 0}, {"pagina": 0}, {"pagina": "x"}])
def test_limites_de_pagina(productos, parametros):
    assert productos.get("/productos", params=parametros).status_code == 422


def test_codigos_de_recursos_inexistentes(productos, pedidos, cliente):
    assert productos.get("/productos/999999").status_code == 404
    assert pedidos.get("/pedidos/999999", headers=cliente).status_code == 404


def test_registro_duplicado_y_datos_no_validos(auth):
    datos = {"usuario": "repetido", "contrasena": "x" * 12}
    auth.post("/auth/registro", json=datos)
    assert auth.post("/auth/registro", json=datos).status_code == 409
    assert auth.post("/auth/registro", json={"usuario": "a"}).status_code == 422
    assert auth.post("/auth/registro", content=b"{no es json",
                     headers={"Content-Type": "application/json"}).status_code == 422


@pytest.mark.parametrize("cuerpo", [
    {"producto_id": 1},
    {"producto_id": 1, "cantidad": 0},
    {"producto_id": 1, "cantidad": 51},
    {"producto_id": 1, "cantidad": 1, "total": 0.01},
])
def test_pedido_no_valido(pedidos, cliente, cuerpo):
    assert pedidos.post("/pedidos", json=cuerpo, headers=cliente).status_code == 422
