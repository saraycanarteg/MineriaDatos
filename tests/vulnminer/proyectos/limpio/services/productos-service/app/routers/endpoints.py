from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.seguridad import solo_admin

router = APIRouter()
productos: dict[int, dict] = {1: {"id": 1, "nombre": "Teclado", "precio": 25.0}}


class Producto(BaseModel):
    nombre: str = Field(min_length=1, max_length=100)
    precio: float = Field(gt=0, le=100000)



@router.get("/productos")
def listar(pagina: int = Query(1, ge=1), tamano: int = Query(20, ge=1, le=100)):
    inicio = (pagina - 1) * tamano
    return list(productos.values())[inicio:inicio + tamano]


@router.get("/productos/{producto_id}")
def obtener(producto_id: int):
    if producto_id not in productos:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No existe")
    return productos[producto_id]


@router.post("/productos", status_code=status.HTTP_201_CREATED)
def crear(datos: Producto, admin: dict = Depends(solo_admin)):
    nuevo_id = max(productos, default=0) + 1
    productos[nuevo_id] = {"id": nuevo_id, "nombre": datos.nombre, "precio": datos.precio}
    return productos[nuevo_id]


@router.delete("/productos/{producto_id}", status_code=status.HTTP_204_NO_CONTENT)
def eliminar(producto_id: int, admin: dict = Depends(solo_admin)):
    if productos.pop(producto_id, None) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No existe")
