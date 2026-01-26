"""
Alerts router: list SOC alerts, resolve. RBAC: analyst+ can resolve.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from auth import get_current_user, require_role
from response_engine import get_alerts, resolve_alert

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("")
async def list_alerts(
    limit: int = Query(100, ge=1, le=500),
    resolved: Optional[bool] = Query(None),
    user=Depends(require_role("admin", "analyst", "viewer")),
):
    """List alerts (all roles)."""
    return {"alerts": get_alerts(limit=limit, resolved=resolved)}


@router.post("/{alert_id}/resolve")
async def resolve(
    alert_id: str,
    user=Depends(require_role("admin", "analyst")),
):
    """Mark alert as resolved (analyst/admin only)."""
    ok = resolve_alert(alert_id)
    if not ok:
        raise HTTPException(404, "Alert not found")
    return {"ok": True, "alert_id": alert_id}
