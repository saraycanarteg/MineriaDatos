from itertools import count

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field

from app.seguridad import solo_admin

router = APIRouter()
productos: dict[int, dict] = {
    1: {"id": 1, "nombre": "Teclado", "precio": 25.0},
    2: {"id": 2, "nombre": "Mouse", "precio": 12.5},
    3: {"id": 3, "nombre": "Monitor", "precio": 180.0},
}
siguiente_id = count(len(productos) + 1)


class DatosProducto(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nombre: str = Field(min_length=1, max_length=100)
    precio: float = Field(gt=0, le=100000)


def buscar(producto_id: int) -> dict:
    if producto_id not in productos:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No existe")
    return productos[producto_id]


@router.get("/productos")
def listar(pagina: int = Query(1, ge=1), tamano: int = Query(20, ge=1, le=100),
           precio_min: float = Query(0, ge=0), precio_max: float = Query(100000, ge=0)):
    filtrados = [p for p in productos.values() if precio_min <= p["precio"] <= precio_max]
    inicio = (pagina - 1) * tamano
    return filtrados[inicio:inicio + tamano]


@router.get("/productos/{producto_id}")
def obtener(producto_id: int):
    return buscar(producto_id)


@router.post("/productos", status_code=status.HTTP_201_CREATED)
def crear(datos: DatosProducto, admin: dict = Depends(solo_admin)):
    nuevo_id = next(siguiente_id)
    productos[nuevo_id] = {"id": nuevo_id, "nombre": datos.nombre, "precio": datos.precio}
    return productos[nuevo_id]


@router.put("/productos/{producto_id}")
def reemplazar(producto_id: int, datos: DatosProducto, admin: dict = Depends(solo_admin)):
    buscar(producto_id)
    productos[producto_id] = {"id": producto_id, "nombre": datos.nombre, "precio": datos.precio}
    return productos[producto_id]


@router.delete("/productos/{producto_id}", status_code=status.HTTP_204_NO_CONTENT)
def eliminar(producto_id: int, admin: dict = Depends(solo_admin)):
    buscar(producto_id)
    del productos[producto_id]
