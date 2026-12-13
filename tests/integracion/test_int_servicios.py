"""Los tres servicios juntos: token compartido y llamada de pedidos a productos."""


def test_el_token_de_auth_vale_en_los_otros_servicios(cliente, pedidos, productos):
    assert pedidos.get("/pedidos", headers=cliente).status_code == 200
    # 403 (y no 401): productos-service reconoce el token y revisa su rol
    nuevo = {"nombre": "Cable", "precio": 3}
    assert productos.post("/productos", json=nuevo, headers=cliente).status_code == 403


def test_pedidos_toma_el_precio_de_productos(cliente, pedidos, producto_nuevo):
    respuesta = pedidos.post("/pedidos", json={"producto_id": producto_nuevo["id"], "cantidad": 3},
                             headers=cliente)
    assert respuesta.status_code == 201, respuesta.text
    assert respuesta.json()["total"] == 91.5


def test_pedido_de_un_producto_que_el_catalogo_no_tiene(cliente, pedidos):
    respuesta = pedidos.post("/pedidos", json={"producto_id": 999999, "cantidad": 1}, headers=cliente)
    assert respuesta.status_code == 422
