import base64
import pickle

from fastapi import APIRouter, Depends, Request

from app.seguridad import usuario_actual

router = APIRouter()


@router.post("/pedidos/importar")
async def importar(request: Request, usuario: dict = Depends(usuario_actual)):
    cuerpo = await request.body()
    pedidos = pickle.loads(base64.b64decode(cuerpo))
    return {"importados": len(pedidos)}
