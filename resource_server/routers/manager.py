from fastapi import APIRouter

from ..dependencies import DbSession, ManagerPrincipal
from ..schemas import ReportResponse
from ..services import build_report

router = APIRouter(prefix="/api/manager", tags=["Manager"])


@router.get("/reports", response_model=ReportResponse)
def manager_reports(_principal: ManagerPrincipal, db: DbSession):
    return build_report(db)
