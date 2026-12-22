from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings
from .models import User
from .security import hash_password

SEED_USERS = (
    ("admin", "ADMIN", "Администратор системы", "admin@university.local", "seed_admin_password"),
    ("manager", "MANAGER", "Менеджер заказов", "manager@university.local", "seed_manager_password"),
    ("user", "USER", "Обычный пользователь", "user@university.local", "seed_user_password"),
)


def seed_users(db: Session, settings: Settings) -> None:
    """Создаёт демонстрационные учётные записи с bcrypt-хешами паролей."""
    created = False
    for username, role, full_name, email, password_field in SEED_USERS:
        existing = db.scalar(select(User).where(User.username == username))
        if existing is not None:
            continue
        password = getattr(settings, password_field).get_secret_value()
        db.add(
            User(
                username=username,
                password_hash=hash_password(password),
                role=role,
                full_name=full_name,
                email=email,
                is_active=True,
            )
        )
        created = True
    if created:
        db.commit()
