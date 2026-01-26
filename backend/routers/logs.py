"""
Logs router: REST ingest (batch), IDS-style inspection, AI inference, response engine.
"""

from typing import List, Optional

from fastapi import APIRouter, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from auth import get_current_user_optional
from ids_rules import ids_inspect
from inference import get_inference_engine
from response_engine import execute_actions
from schemas import LogBatch, LogEvent, RiskResult, Severity
from websocket_manager import broadcast_log_event, broadcast_alert

router = APIRouter(prefix="/logs", tags=["logs"])
bearer = HTTPBearer(auto_error=False)


@router.post("/batch", response_model=RiskResult)
async def ingest_batch(batch: LogBatch, request: Request):
    """
    Ingest log batch from client agent. Runs IDS rules, AI inference, and
    autonomous response actions. No auth required for ingest (agent use).
    """
    events = batch.events
    if not events:
        return RiskResult(risk_score=0.0, severity=Severity.LOW, is_threat=False, reasons=["No events."])

    # Broadcast ALL events to dashboard for real-time monitoring
    for event in events:
        event_dict = event.model_dump(mode="json") if hasattr(event, "model_dump") else event
        await broadcast_log_event(event_dict)
    
    engine = get_inference_engine()
    risk = engine.run(events)
    ids_hits = ids_inspect(events)

    # Boost risk if IDS rules fire
    if ids_hits and risk.risk_score < 50:
        risk.risk_score = min(100.0, risk.risk_score + 20.0)
        risk.reasons = risk.reasons + [f"IDS rules triggered: {', '.join(ids_hits[:3])}"]
        risk.severity = Severity.CRITICAL if risk.risk_score >= 70 else (Severity.MEDIUM if risk.risk_score >= 40 else Severity.LOW)
        risk.is_threat = risk.risk_score >= 40

    # Detect REAL suspicious activities (not normal browser/app usage)
    normal_activities = [
        "chrome", "browser", "edge", "firefox", "explorer", "notepad",
        "word", "excel", "powerpoint", "pdf", "viewer", "reader"
    ]
    
    # Check for ACTUAL suspicious patterns in event_type (not in commands/paths)
    suspicious_event_types = [
        "usb_insertion", "file_copy_usb", "usb_device",
        "privilege_escalation", "suspicious_process"
    ]
    
    # Check for suspicious indicators
    has_suspicious_event_type = any(
        any(susp_type in str(event_dict.get("event_type", "")).lower() 
            for susp_type in suspicious_event_types)
        for event_dict in [e.model_dump(mode="json") if hasattr(e, "model_dump") else e for e in events]
    )
    
    # Check for privilege escalation or root access flags
    has_privilege_escalation = any(
        event_dict.get("privilege_escalation", False) or 
        event_dict.get("root_access", False)
        for event_dict in [e.model_dump(mode="json") if hasattr(e, "model_dump") else e for e in events]
    )
    
    # Check for large file uploads (>10MB)
    has_large_upload = any(
        (event_dict.get("bytes_uploaded", 0) or 0) > 10_000_000
        for event_dict in [e.model_dump(mode="json") if hasattr(e, "model_dump") else e for e in events]
    )

    # Check for very large uploads (>100MB) - escalate to high/critical immediately
    has_very_large_upload = any(
        (event_dict.get("bytes_uploaded", 0) or 0) >= 100_000_000
        for event_dict in [e.model_dump(mode="json") if hasattr(e, "model_dump") else e for e in events]
    )
    
    # Check if it's normal activity (browser, office apps, etc.)
    is_normal_activity = any(
        any(normal in str(event_dict.get("command", "")).lower() or 
            normal in str(event_dict.get("file_path", "")).lower()
            for normal in normal_activities)
        for event_dict in [e.model_dump(mode="json") if hasattr(e, "model_dump") else e for e in events]
    )
    
    # Only flag as suspicious if REAL indicators exist AND not normal activity
    has_suspicious = (has_suspicious_event_type or has_privilege_escalation or has_large_upload) and not is_normal_activity
    
    if has_suspicious and risk.risk_score < 40:
        risk.risk_score = min(100.0, risk.risk_score + 30.0)  # Boost for suspicious activity
        risk.severity = Severity.MEDIUM if risk.risk_score >= 40 else Severity.LOW
        risk.is_threat = risk.risk_score >= 40
        if has_suspicious_event_type:
            risk.reasons.append("Suspicious activity pattern detected (USB/file copy/privilege escalation)")
        if has_privilege_escalation:
            risk.reasons.append("Privilege escalation or root access detected")
        if has_large_upload:
            risk.reasons.append("Large file upload detected (potential data exfiltration)")

    # If a very large upload (>=100MB) occurred, escalate to critical/high risk immediately
    if has_very_large_upload:
        risk.risk_score = max(risk.risk_score, 90.0)
        risk.severity = Severity.CRITICAL
        risk.is_threat = True
        risk.reasons.append("Very large file transfer detected (>=100MB) — immediate critical alert")

    user_id = events[-1].user_id if events else None
    host_id = batch.host_id or (events[-1].host_id if events else None)
    session_id = events[-1].session_id if events else None
    ip_address = request.client.host if request.client else None

    # Generate alert ONLY for real threats (risk >= 40), not for normal activities
    if risk.is_threat:
        actions, alert = execute_actions(
            risk, events, user_id=user_id, host_id=host_id,
            session_id=session_id, ip_address=ip_address,
        )
        if alert:
            await broadcast_alert(alert)

    return risk


@router.post("/single", response_model=RiskResult)
async def ingest_single(evt: LogEvent, request: Request):
    """Single event ingest (convenience). Treated as batch of one."""
    return await ingest_batch(LogBatch(events=[evt]), request)
