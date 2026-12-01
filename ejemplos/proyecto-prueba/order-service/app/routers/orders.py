import logging
from decimal import Decimal

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Order, OrderLine
from ..schemas import OrderCreate, OrderOut
from ..security import CurrentUser, get_current_user

router = APIRouter(prefix="/api/orders", tags=["orders"])
log = logging.getLogger("order-service")


@router.get("", response_model=list[OrderOut])
def my_orders(page: int = Query(0, ge=0), size: int = Query(20, ge=1, le=100),
              db: Session = Depends(get_db), user: CurrentUser = Depends(get_current_user)):
    stmt = (select(Order).where(Order.customer_id == user.id)
            .order_by(Order.created_at.desc()).offset(page * size).limit(size))
    return db.scalars(stmt).all()


@router.get("/{order_id}", response_model=OrderOut)
def get_order(order_id: int, db: Session = Depends(get_db), user: CurrentUser = Depends(get_current_user)):
    order = db.get(Order, order_id)
    if order is None or order.customer_id != user.id:
        raise HTTPException(status_code=404, detail="Pedido no encontrado")
    return order


@router.post("", response_model=OrderOut, status_code=201)
def create_order(data: OrderCreate, db: Session = Depends(get_db), user: CurrentUser = Depends(get_current_user)):
    order = Order(customer_id=user.id, shipping_address=data.shipping_address, total=Decimal("0"))
    for line in data.lines:
        order.lines.append(OrderLine(sku=line.sku, quantity=line.quantity, unit_price=Decimal("0")))
    db.add(order)
    db.commit()
    log.info("pedido %s creado por %s", order.id, user.id)
    return order


@router.patch("/{order_id}", response_model=OrderOut)
def update_order(order_id: int, changes: dict = Body(...), db: Session = Depends(get_db),
                 user: CurrentUser = Depends(get_current_user)):
    order = db.get(Order, order_id)
    if order is None or order.customer_id != user.id:
        raise HTTPException(status_code=404, detail="Pedido no encontrado")
    for field, value in changes.items():
        setattr(order, field, value)
    db.commit()
    return order
