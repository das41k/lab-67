from decimal import Decimal

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import utcnow
from .dependencies import Principal
from .models import Order, Product, UserProfile
from .schemas import (
    OrderCreate,
    OrderStatus,
    OrderStatusUpdate,
    ProductCreate,
    ProductUpdate,
    ReportResponse,
    UserProfileRead,
)

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "NEW": {"PROCESSING", "CANCELLED"},
    "PROCESSING": {"SHIPPED", "CANCELLED"},
    "SHIPPED": {"COMPLETED"},
    "COMPLETED": set(),
    "CANCELLED": set(),
}


def _get_product_or_404(db: Session, product_id: int) -> Product:
    product = db.get(Product, product_id)
    if product is None:
        raise HTTPException(status_code=404, detail="Товар не найден")
    return product


def list_products(db: Session, include_inactive: bool = False) -> list[Product]:
    query = select(Product).order_by(Product.id)
    if not include_inactive:
        query = query.where(Product.is_active.is_(True))
    return list(db.scalars(query).all())


def create_product(db: Session, data: ProductCreate) -> Product:
    duplicate = db.scalar(select(Product).where(Product.name == data.name))
    if duplicate is not None:
        raise HTTPException(status_code=409, detail="Товар с таким названием уже существует")
    product = Product(
        name=data.name,
        description=data.description,
        price=data.price,
        stock=data.stock,
        is_active=True,
    )
    db.add(product)
    db.commit()
    db.refresh(product)
    return product


def update_product(db: Session, product_id: int, data: ProductUpdate) -> Product:
    product = _get_product_or_404(db, product_id)
    changes = data.model_dump(exclude_unset=True)
    for required_field in ("name", "price", "stock", "is_active"):
        if required_field in changes and changes[required_field] is None:
            raise HTTPException(
                status_code=422,
                detail=f"Поле {required_field} не может быть null",
            )
    if "description" in changes and changes["description"] is None:
        changes["description"] = ""
    new_name = changes.get("name")
    if new_name and new_name != product.name:
        duplicate = db.scalar(select(Product).where(Product.name == new_name))
        if duplicate is not None:
            raise HTTPException(status_code=409, detail="Товар с таким названием уже существует")
    for field, value in changes.items():
        setattr(product, field, value)
    product.updated_at = utcnow()
    db.commit()
    db.refresh(product)
    return product


def delete_product(db: Session, product_id: int) -> None:
    product = _get_product_or_404(db, product_id)
    db.delete(product)
    db.commit()


def _restore_stock(db: Session, order: Order) -> None:
    product = db.get(Product, order.product_id)
    if product is not None:
        product.stock += order.quantity
        product.updated_at = utcnow()


def create_order(db: Session, principal: Principal, data: OrderCreate) -> Order:
    product = _get_product_or_404(db, data.product_id)
    if not product.is_active:
        raise HTTPException(status_code=409, detail="Товар снят с продажи")
    if product.stock < data.quantity:
        raise HTTPException(
            status_code=409,
            detail=f"Недостаточно товара на складе (доступно: {product.stock})",
        )

    unit_price = Decimal(product.price)
    total = (unit_price * data.quantity).quantize(Decimal("0.01"))
    product.stock -= data.quantity
    product.updated_at = utcnow()

    order = Order(
        owner_username=principal.username,
        product_id=product.id,
        product_name=product.name,
        quantity=data.quantity,
        unit_price=unit_price,
        total=total,
        status=OrderStatus.NEW.value,
    )
    db.add(order)
    db.commit()
    db.refresh(order)
    return order


def _get_order_or_404(db: Session, order_id: int) -> Order:
    order = db.get(Order, order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="Заказ не найден")
    return order


def get_order_for_principal(db: Session, principal: Principal, order_id: int) -> Order:
    """Проверка владельца объекта: USER видит только собственные заказы."""
    order = _get_order_or_404(db, order_id)
    if order.owner_username != principal.username and not principal.has_any_role(
        "ADMIN", "MANAGER"
    ):
        raise HTTPException(
            status_code=403,
            detail="Доступ запрещён: заказ принадлежит другому пользователю",
        )
    return order


def list_orders_for_principal(db: Session, principal: Principal) -> list[Order]:
    query = select(Order).order_by(Order.id.desc())
    if not principal.has_any_role("ADMIN", "MANAGER"):
        query = query.where(Order.owner_username == principal.username)
    return list(db.scalars(query).all())


def cancel_order(db: Session, principal: Principal, order_id: int) -> Order:
    order = get_order_for_principal(db, principal, order_id)
    if order.status not in ("NEW", "PROCESSING"):
        raise HTTPException(
            status_code=409,
            detail=f"Нельзя отменить заказ в статусе {order.status}",
        )
    order.status = OrderStatus.CANCELLED.value
    order.updated_at = utcnow()
    _restore_stock(db, order)
    db.commit()
    db.refresh(order)
    return order


def change_order_status(
    db: Session, order_id: int, data: OrderStatusUpdate
) -> Order:
    order = _get_order_or_404(db, order_id)
    current = order.status
    target = data.status.value
    if target == current:
        raise HTTPException(status_code=409, detail=f"Заказ уже находится в статусе {current}")
    if target not in ALLOWED_TRANSITIONS.get(current, set()):
        raise HTTPException(
            status_code=409,
            detail=f"Недопустимый переход статуса: {current} -> {target}",
        )
    if target == OrderStatus.CANCELLED.value:
        _restore_stock(db, order)
    order.status = target
    order.updated_at = utcnow()
    db.commit()
    db.refresh(order)
    return order


def build_report(db: Session) -> ReportResponse:
    orders = list(db.scalars(select(Order)).all())
    by_status = {status.value: 0 for status in OrderStatus}
    revenue = Decimal("0.00")
    for order in orders:
        by_status[order.status] = by_status.get(order.status, 0) + 1
        if order.status != OrderStatus.CANCELLED.value:
            revenue += Decimal(order.total)
    active_products = len(
        db.scalars(select(Product).where(Product.is_active.is_(True))).all()
    )
    users_total = len(db.scalars(select(UserProfile)).all())
    return ReportResponse(
        orders_total=len(orders),
        by_status=by_status,
        revenue=revenue.quantize(Decimal("0.01")),
        active_products=active_products,
        users_total=users_total,
    )


def list_user_profiles(db: Session) -> list[UserProfileRead]:
    users = db.scalars(select(UserProfile).order_by(UserProfile.id)).all()
    return [UserProfileRead.model_validate(user) for user in users]


def update_user_status(
    db: Session, username: str, is_active: bool, actor: Principal
) -> UserProfile:
    profile = db.scalar(select(UserProfile).where(UserProfile.username == username))
    if profile is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if username == actor.username and not is_active:
        raise HTTPException(status_code=400, detail="Нельзя заблокировать собственную учётную запись")
    profile.is_active = is_active
    db.commit()
    db.refresh(profile)
    return profile
