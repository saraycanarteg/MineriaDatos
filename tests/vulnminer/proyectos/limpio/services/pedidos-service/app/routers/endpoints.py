import os

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.seguridad import usuario_actual

router = APIRouter()
URL_PRODUCTOS = os.environ.get("URL_PRODUCTOS", "http://productos-service:8000")
pedidos: dict[int, dict] = {}


class NuevoPedido(BaseModel):
    producto_id: int = Field(ge=1)
    cantidad: int = Field(ge=1, le=50)



@router.post("/pedidos", status_code=status.HTTP_201_CREATED)
def crear(datos: NuevoPedido, usuario: dict = Depends(usuario_actual)):
    respuesta = httpx.get(f"{URL_PRODUCTOS}/productos/{datos.producto_id}", timeout=5)
    if respuesta.status_code != 200:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Producto inexistente")
    producto = respuesta.json()
    pedido_id = len(pedidos) + 1
    pedidos[pedido_id] = {"id": pedido_id, "dueno": usuario["sub"], "producto_id": producto["id"],
                          "cantidad": datos.cantidad, "total": producto["precio"] * datos.cantidad}
    return pedidos[pedido_id]


@router.get("/pedidos")
def listar(usuario: dict = Depends(usuario_actual)):
    return [p for p in pedidos.values() if p["dueno"] == usuario["sub"]]


@router.get("/pedidos/{pedido_id}")
def obtener(pedido_id: int, usuario: dict = Depends(usuario_actual)):
    pedido = pedidos.get(pedido_id)
    if pedido is None or pedido["dueno"] != usuario["sub"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No existe")
    return pedido
