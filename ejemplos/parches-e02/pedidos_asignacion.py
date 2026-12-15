from fastapi import APIRouter, Depends, HTTPException, Request

from app.seguridad import usuario_actual

router = APIRouter()


class Pedido:
    def __init__(self, dueno: str, producto_id: int, cantidad: int):
        self.dueno = dueno
        self.producto_id = producto_id
        self.cantidad = cantidad
        self.estado = "pendiente"


pedidos: dict[int, Pedido] = {}


@router.put("/pedidos/{pedido_id}")
async def actualizar(pedido_id: int, request: Request, usuario: dict = Depends(usuario_actual)):
    pedido = pedidos.get(pedido_id)
    if pedido is None or pedido.dueno != usuario["sub"]:
        raise HTTPException(status_code=404, detail="No existe")
    datos = await request.json()
    for campo, valor in datos.items():
        setattr(pedido, campo, valor)
    return pedido.__dict__
