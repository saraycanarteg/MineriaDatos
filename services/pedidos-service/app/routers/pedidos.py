import os
from itertools import count

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from app.seguridad import usuario_actual

router = APIRouter()
URL_PRODUCTOS = os.environ.get("URL_PRODUCTOS", "http://productos-service:8000")
pedidos: dict[int, dict] = {}
siguiente_id = count(1)


class NuevoPedido(BaseModel):
    model_config = ConfigDict(extra="forbid")

    producto_id: int = Field(ge=1)
    cantidad: int = Field(ge=1, le=50)


def consultar_producto(producto_id: int) -> dict:
    """El precio se toma de productos-service: el cliente no puede enviarlo."""
    try:
        respuesta = httpx.get(f"{URL_PRODUCTOS}/productos/{producto_id}", timeout=5)
    except httpx.HTTPError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Catálogo no disponible")
    if respuesta.status_code != 200:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Producto inexistente")
    return respuesta.json()


@router.post("/pedidos", status_code=status.HTTP_201_CREATED)
def crear(datos: NuevoPedido, usuario: dict = Depends(usuario_actual)):
    producto = consultar_producto(datos.producto_id)
    pedido_id = next(siguiente_id)
    pedidos[pedido_id] = {"id": pedido_id, "dueno": usuario["sub"], "producto_id": producto["id"],
                          "cantidad": datos.cantidad, "total": round(producto["precio"] * datos.cantidad, 2)}
    return pedidos[pedido_id]


@router.get("/pedidos")
def listar(usuario: dict = Depends(usuario_actual)):
    return [p for p in pedidos.values() if p["dueno"] == usuario["sub"]]


@router.get("/pedidos/{pedido_id}")
def obtener(pedido_id: int, usuario: dict = Depends(usuario_actual)):
    # mismo 404 si no existe o es de otro usuario: no se revela qué pedidos hay (BOLA)
    pedido = pedidos.get(pedido_id)
    if pedido is None or pedido["dueno"] != usuario["sub"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No existe")
    return pedido
