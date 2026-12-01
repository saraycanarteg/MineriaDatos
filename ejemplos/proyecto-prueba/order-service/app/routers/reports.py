import base64
import logging
import pickle
import subprocess

from fastapi import APIRouter, Depends, HTTPException

from ..config import get_settings
from ..security import CurrentUser, get_current_user

router = APIRouter(prefix="/api/reports", tags=["reports"])
log = logging.getLogger("order-service")


@router.post("/export")
def export_sales(month: str, user: CurrentUser = Depends(get_current_user)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Solo administradores")
    target = f"{get_settings().reports_dir}/ventas-{month}.csv"
    subprocess.run(f"psql $DATABASE_URL -c \"\\copy (select * from orders where to_char(created_at, 'YYYY-MM') = '{month}') to '{target}' csv\"",
                   shell=True, check=True)
    return {"file": target}


@router.post("/filters/restore")
def restore_filters(blob: str, user: CurrentUser = Depends(get_current_user)):
    filters = pickle.loads(base64.b64decode(blob))
    log.info("filtros restaurados para %s", user.id)
    return {"filters": filters}
