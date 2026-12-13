"""
Fixtures de las pruebas que corren contra `docker compose up`.

Necesitan JWT_SECRET y ADMIN_CONTRASENA con los mismos valores con los que se
levantó el compose. httpx se importa dentro de las fixtures para que
`pytest tests/vulnminer` no dependa de tests/requirements.txt.
"""

import os
import secrets

import pytest

URLS = {
    "auth": os.environ.get("URL_AUTH", "http://127.0.0.1:8001"),
    "productos": os.environ.get("URL_PRODUCTOS", "http://127.0.0.1:8002"),
    "pedidos": os.environ.get("URL_PEDIDOS", "http://127.0.0.1:8003"),
}


def _cliente(servicio):
    import httpx

    with httpx.Client(base_url=URLS[servicio], timeout=10) as cliente:
        yield cliente


@pytest.fixture
def auth():
    yield from _cliente("auth")


@pytest.fixture
def productos():
    yield from _cliente("productos")


@pytest.fixture
def pedidos():
    yield from _cliente("pedidos")


@pytest.fixture
def iniciar_sesion(auth):
    """Devuelve la cabecera Authorization de unas credenciales."""
    def entrar(usuario, contrasena):
        respuesta = auth.post("/auth/login", json={"usuario": usuario, "contrasena": contrasena})
        assert respuesta.status_code == 200, respuesta.text
        return {"Authorization": f"Bearer {respuesta.json()['access_token']}"}

    return entrar


@pytest.fixture
def nuevo_cliente(auth, iniciar_sesion):
    """Registra un usuario distinto en cada llamada y devuelve su cabecera."""
    def crear():
        usuario, contrasena = f"u-{secrets.token_hex(6)}", secrets.token_urlsafe(12)
        respuesta = auth.post("/auth/registro", json={"usuario": usuario, "contrasena": contrasena})
        assert respuesta.status_code == 201, respuesta.text
        return iniciar_sesion(usuario, contrasena)

    return crear


@pytest.fixture
def cliente(nuevo_cliente):
    return nuevo_cliente()


@pytest.fixture
def admin(iniciar_sesion):
    contrasena = os.environ.get("ADMIN_CONTRASENA")
    assert contrasena, "Defina ADMIN_CONTRASENA antes de levantar el compose y correr las pruebas"
    return iniciar_sesion(os.environ.get("ADMIN_USUARIO", "admin"), contrasena)


@pytest.fixture
def producto_nuevo(productos, admin):
    """Un producto creado para la prueba; se elimina al terminar."""
    respuesta = productos.post("/productos", json={"nombre": "Audífonos", "precio": 30.5}, headers=admin)
    assert respuesta.status_code == 201, respuesta.text
    producto = respuesta.json()
    yield producto
    productos.delete(f"/productos/{producto['id']}", headers=admin)
