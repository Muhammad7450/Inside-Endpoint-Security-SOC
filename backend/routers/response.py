"""
Response router: list terminated sessions, revoked access, isolated IPs.
"""

from fastapi import APIRouter, Depends

from auth import require_role
from response_engine import get_terminated_sessions, get_revoked_access, get_isolated_ips

router = APIRouter(prefix="/response", tags=["response"])


@router.get("/actions")
async def list_actions(user=Depends(require_role("admin", "analyst", "viewer"))):
    """List autonomous response actions (sessions, users, IPs)."""
    return {
        "terminated_sessions": get_terminated_sessions(),
        "revoked_access": get_revoked_access(),
        "isolated_ips": get_isolated_ips(),
    }
