from datetime import datetime
from decimal import Decimal
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class OrderStatus(str, Enum):
    NEW = "NEW"
    PROCESSING = "PROCESSING"
    SHIPPED = "SHIPPED"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"


class HealthResponse(BaseModel):
    status: str
    service: str


class PublicInfoResponse(BaseModel):
    service: str
    version: str
    message: str
    endpoints: dict[str, str]


class ProductCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    price: Decimal = Field(gt=0, max_digits=12, decimal_places=2)
    stock: int = Field(default=0, ge=0, le=1_000_000)


class ProductUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    price: Decimal | None = Field(default=None, gt=0, max_digits=12, decimal_places=2)
    stock: int | None = Field(default=None, ge=0, le=1_000_000)
    is_active: bool | None = None


class ProductRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str
    price: Decimal
    stock: int
    is_active: bool


class OrderCreate(BaseModel):
    product_id: int = Field(gt=0)
    quantity: int = Field(ge=1, le=1000)


class OrderStatusUpdate(BaseModel):
    status: OrderStatus


class OrderRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    owner_username: str
    product_id: int
    product_name: str
    quantity: int
    unit_price: Decimal
    total: Decimal
    status: OrderStatus
    created_at: datetime
    updated_at: datetime


class UserProfileRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    username: str
    full_name: str
    email: str
    role: str
    is_active: bool


class UserStatusUpdate(BaseModel):
    is_active: bool


class TokenClaimsView(BaseModel):
    sub: str
    iss: str
    aud: str | list[str]
    client_id: str | None = None
    scope: list[str]
    roles: list[str]
    iat: int
    exp: int
    jti: str


class ProfileResponse(BaseModel):
    username: str
    full_name: str
    email: str
    role: str
    is_active: bool
    authorities: list[str]
    token: TokenClaimsView


class ReportResponse(BaseModel):
    orders_total: int
    by_status: dict[str, int]
    revenue: Decimal
    active_products: int
    users_total: int
