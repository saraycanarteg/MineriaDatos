"""Recorridos completos de un usuario."""


def test_flujo_de_compra(cliente, auth, productos, pedidos):
    assert auth.get("/auth/me", headers=cliente).json()["rol"] == "cliente"

    elegido = productos.get("/productos").json()[0]
    assert productos.get(f"/productos/{elegido['id']}").json() == elegido

    pedido = pedidos.post("/pedidos", json={"producto_id": elegido["id"], "cantidad": 2}, headers=cliente)
    assert pedido.status_code == 201, pedido.text
    pedido = pedido.json()
    assert pedido["total"] == elegido["precio"] * 2
    assert pedidos.get("/pedidos", headers=cliente).json() == [pedido]
    assert pedidos.get(f"/pedidos/{pedido['id']}", headers=cliente).json() == pedido


def test_el_administrador_cambia_el_catalogo(admin, cliente, productos, pedidos, producto_nuevo):
    ruta = f"/productos/{producto_nuevo['id']}"
    orden = {"producto_id": producto_nuevo["id"], "cantidad": 1}
    anterior = pedidos.post("/pedidos", json=orden, headers=cliente).json()

    cambio = productos.put(ruta, json={"nombre": "Audífonos", "precio": 40}, headers=admin)
    assert cambio.status_code == 200
    assert pedidos.post("/pedidos", json=orden, headers=cliente).json()["total"] == 40
    # el pedido ya hecho conserva su precio
    assert pedidos.get(f"/pedidos/{anterior['id']}", headers=cliente).json()["total"] == 30.5

    assert productos.delete(ruta, headers=admin).status_code == 204
    assert pedidos.post("/pedidos", json=orden, headers=cliente).status_code == 422
