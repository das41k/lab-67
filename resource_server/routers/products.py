from fastapi import APIRouter, Response

from ..dependencies import CurrentPrincipal, DbSession, ManagerPrincipal
from ..schemas import ProductCreate, ProductRead, ProductUpdate
from ..services import (
    create_product,
    delete_product,
    list_products,
    update_product,
)

router = APIRouter(prefix="/api/products", tags=["Products"])


@router.get("", response_model=list[ProductRead])
def get_products(
    _principal: CurrentPrincipal, db: DbSession, include_inactive: bool = False
):
    return list_products(db, include_inactive=include_inactive)


@router.post("", response_model=ProductRead, status_code=201)
def add_product(payload: ProductCreate, _principal: ManagerPrincipal, db: DbSession):
    return create_product(db, payload)


@router.patch("/{product_id}", response_model=ProductRead)
def edit_product(
    product_id: int,
    payload: ProductUpdate,
    _principal: ManagerPrincipal,
    db: DbSession,
):
    return update_product(db, product_id, payload)


@router.delete("/{product_id}", status_code=204)
def remove_product(product_id: int, _principal: ManagerPrincipal, db: DbSession):
    delete_product(db, product_id)
    return Response(status_code=204)
