from fastapi import APIRouter

from ..dependencies import DbSession
from ..schemas import ProductRead, PublicInfoResponse
from ..services import list_products

router = APIRouter(prefix="/api/public", tags=["Public"])


@router.get("/info", response_model=PublicInfoResponse)
def public_info():
    return PublicInfoResponse(
        service="Orders API (Resource Server)",
        version="1.0.0",
        message="Public API is available",
        endpoints={
            "catalog": "/api/public/catalog",
            "profile": "/api/user/profile",
            "products": "/api/products",
            "orders": "/api/orders",
            "manager_reports": "/api/manager/reports",
            "admin_users": "/api/admin/users",
        },
    )


@router.get("/catalog", response_model=list[ProductRead])
def public_catalog(db: DbSession):
    return list_products(db)
