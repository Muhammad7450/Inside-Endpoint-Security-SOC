"""
Autonomous Response Engine: executes actions on insider threat detection.
No human approval. Actions: session termination, access revocation, IP isolation, alert generation.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from schemas import Alert, LogEvent, ResponseAction, RiskResult, Severity

logger = logging.getLogger(__name__)

# In-memory state for demo. Use Redis/DB in production.
_terminated_sessions: Set[str] = set()
_revoked_access: Set[str] = set()
_isolated_ips: Set[str] = set()
_alerts: List[Dict[str, Any]] = []


def _log_hash(events: List[LogEvent]) -> str:
    """Log integrity: hash event batch for tamper detection."""
    raw = json.dumps(
        [e.model_dump(mode="json") for e in events],
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(raw.encode()).hexdigest()


def _severity_to_actions(severity: Severity) -> List[ResponseAction]:
    """Map severity to automatic response actions."""
    if severity == Severity.CRITICAL:
        return [
            ResponseAction.SESSION_TERMINATE,
            ResponseAction.ACCESS_REVOKE,
            ResponseAction.IP_ISOLATE,
            ResponseAction.ALERT_GENERATE,
        ]
    if severity == Severity.MEDIUM:
        return [
            ResponseAction.SESSION_TERMINATE,
            ResponseAction.ALERT_GENERATE,
        ]
    return [ResponseAction.ALERT_GENERATE]


def execute_actions(
    risk: RiskResult,
    events: List[LogEvent],
    user_id: Optional[str] = None,
    host_id: Optional[str] = None,
    session_id: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> tuple[List[str], Optional[Dict[str, Any]]]:
    """
    Autonomously execute response actions based on severity.
    Returns (actions_taken, last_alert_dict for broadcast).
    """
    actions_taken: List[str] = []
    actions = _severity_to_actions(risk.severity)
    last_alert: Optional[Dict[str, Any]] = None

    for a in actions:
        if a == ResponseAction.SESSION_TERMINATE and session_id:
            _terminated_sessions.add(session_id)
            actions_taken.append("session_terminated")
        elif a == ResponseAction.ACCESS_REVOKE and user_id:
            _revoked_access.add(user_id)
            actions_taken.append("access_revoked")
        elif a == ResponseAction.IP_ISOLATE and ip_address:
            _isolated_ips.add(ip_address)
            actions_taken.append("ip_isolated")
        elif a == ResponseAction.ALERT_GENERATE:
            aid = str(uuid.uuid4())
            log_hash = _log_hash(events)
            
            # Extract activity details from events
            activity_details = []
            for e in events[-5:]:  # Last 5 events
                evt_dict = e.model_dump(mode="json") if hasattr(e, "model_dump") else e
                event_type = evt_dict.get("event_type", "unknown")
                command = evt_dict.get("command") or evt_dict.get("cmd", "")
                file_path = evt_dict.get("file_path") or evt_dict.get("path", "")
                
                if event_type == "application_usage":
                    activity_details.append(f"Apps opened: {command}")
                elif event_type == "user_login" or event_type == "user_session":
                    activity_details.append(f"User session: {command}")
                elif event_type == "usb_insertion":
                    activity_details.append(f"USB inserted: {file_path}")
                elif event_type == "file_copy_usb":
                    bytes_copied = evt_dict.get("bytes_uploaded", 0)
                    activity_details.append(f"Files copied to USB: {command} ({bytes_copied/1000000:.1f}MB)")
                elif command:
                    activity_details.append(f"{event_type}: {command}")
            
            alert = {
                "alert_id": aid,
                "user_id": user_id,
                "host_id": host_id,
                "ip_address": ip_address,
                "session_id": session_id,
                "severity": risk.severity.value,
                "risk_score": risk.risk_score,
                "reasons": risk.reasons,
                "actions_taken": actions_taken.copy(),
                "activity_details": activity_details[:5],  # Last 5 activities
                "created_at": datetime.now(timezone.utc).isoformat(),
                "resolved": False,
                "log_integrity_hash": log_hash,
            }
            _alerts.append(alert)
            actions_taken.append("alert_generated")
            last_alert = alert

    return actions_taken, last_alert


def get_alerts(limit: int = 100, resolved: Optional[bool] = None) -> List[Dict[str, Any]]:
    """Return alerts for SOC dashboard."""
    out = list(_alerts)
    if resolved is not None:
        out = [a for a in out if a.get("resolved") == resolved]
    out.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return out[:limit]


def get_terminated_sessions() -> List[str]:
    return list(_terminated_sessions)


def get_revoked_access() -> List[str]:
    return list(_revoked_access)


def get_isolated_ips() -> List[str]:
    return list(_isolated_ips)


def verify_log_integrity(events: List[LogEvent], stored_hash: str) -> bool:
    """Tamper detection: verify batch hash matches stored."""
    return _log_hash(events) == stored_hash


def resolve_alert(alert_id: str) -> bool:
    """Mark alert as resolved (optional manual override)."""
    for a in _alerts:
        if a.get("alert_id") == alert_id:
            a["resolved"] = True
            return True
    return False
