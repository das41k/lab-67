from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings
from .database import utcnow
from .models import Order, Product, UserProfile

SEED_PROFILES = (
    ("admin", "Администратор системы", "admin@university.local", "ADMIN"),
    ("manager", "Менеджер заказов", "manager@university.local", "MANAGER"),
    ("user", "Обычный пользователь", "user@university.local", "USER"),
)

SEED_PRODUCTS = (
    ("Ноутбук University Pro 14", "14-дюймовый ноутбук для учёбы и работы", Decimal("74990.00"), 12),
    ("Мышь беспроводная", "Оптическая мышь с USB-приёмником", Decimal("1890.00"), 40),
    ("Клавиатура механическая", "Механическая клавиатура с подсветкой", Decimal("5490.00"), 25),
    ("Монитор 27 IPS", "Монитор 27 дюймов, Full HD, IPS", Decimal("22990.00"), 10),
    ("Наушники USB", "Проводные наушники с микрофоном", Decimal("3490.00"), 30),
)


def seed_data(db: Session, settings: Settings) -> None:
    """Первичное заполнение доменной БД: профили пользователей, товары и демо-заказы."""
    created_profiles = False
    for username, full_name, email, role in SEED_PROFILES:
        if db.scalar(select(UserProfile).where(UserProfile.username == username)) is None:
            db.add(
                UserProfile(
                    username=username,
                    full_name=full_name,
                    email=email,
                    role=role,
                    is_active=True,
                )
            )
            created_profiles = True
    if created_profiles:
        db.commit()

    products = list(db.scalars(select(Product).order_by(Product.id)).all())
    if not products:
        for name, description, price, stock in SEED_PRODUCTS:
            db.add(Product(name=name, description=description, price=price, stock=stock))
        db.commit()
        products = list(db.scalars(select(Product).order_by(Product.id)).all())

    if settings.seed_demo_data and products:
        has_orders = db.scalar(select(Order).limit(1)) is not None
        if not has_orders:
            demo_orders = (
                ("user", products[0], 1, "NEW"),
                ("admin", products[1], 2, "PROCESSING"),
            )
            for owner, product, quantity, status in demo_orders:
                if product.stock < quantity:
                    continue
                product.stock -= quantity
                db.add(
                    Order(
                        owner_username=owner,
                        product_id=product.id,
                        product_name=product.name,
                        quantity=quantity,
                        unit_price=Decimal(product.price),
                        total=(Decimal(product.price) * quantity).quantize(Decimal("0.01")),
                        status=status,
                        created_at=utcnow(),
                        updated_at=utcnow(),
                    )
                )
            db.commit()
