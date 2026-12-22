from fastapi import APIRouter

from ..dependencies import CurrentPrincipal, DbSession, ManagerPrincipal
from ..schemas import OrderCreate, OrderRead, OrderStatusUpdate
from ..services import (
    cancel_order,
    change_order_status,
    create_order,
    get_order_for_principal,
    list_orders_for_principal,
)

router = APIRouter(prefix="/api/orders", tags=["Orders"])


@router.get("", response_model=list[OrderRead])
def get_orders(principal: CurrentPrincipal, db: DbSession):
    return list_orders_for_principal(db, principal)


@router.post("", response_model=OrderRead, status_code=201)
def add_order(payload: OrderCreate, principal: CurrentPrincipal, db: DbSession):
    return create_order(db, principal, payload)


@router.get("/{order_id}", response_model=OrderRead)
def get_order(order_id: int, principal: CurrentPrincipal, db: DbSession):
    return get_order_for_principal(db, principal, order_id)


@router.post("/{order_id}/cancel", response_model=OrderRead)
def cancel(order_id: int, principal: CurrentPrincipal, db: DbSession):
    return cancel_order(db, principal, order_id)


@router.patch("/{order_id}/status", response_model=OrderRead)
def update_status(
    order_id: int,
    payload: OrderStatusUpdate,
    _principal: ManagerPrincipal,
    db: DbSession,
):
    return change_order_status(db, order_id, payload)
