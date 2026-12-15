import subprocess

from fastapi import APIRouter, Depends

from app.seguridad import usuario_actual

router = APIRouter()


@router.get("/pedidos/{pedido_id}/factura")
def factura(pedido_id: str, formato: str = "pdf", usuario: dict = Depends(usuario_actual)):
    salida = subprocess.run(f"generar-factura {pedido_id} --formato {formato}", shell=True,
                            capture_output=True, text=True)
    return {"factura": salida.stdout}
