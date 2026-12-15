import json

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from app.seguridad import usuario_actual

router = APIRouter()


class PedidoImportado(BaseModel):
    producto_id: int = Field(ge=1)
    cantidad: int = Field(ge=1, le=50)


@router.post("/pedidos/importar")
async def importar(request: Request, usuario: dict = Depends(usuario_actual)):
    cuerpo = await request.body()
    pedidos = [PedidoImportado.model_validate(p) for p in json.loads(cuerpo)]
    return {"importados": len(pedidos)}
