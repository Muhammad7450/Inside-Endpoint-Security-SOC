"""
WebSocket handlers: /ws/logs (agent ingest), /ws/alerts (dashboard subscribe).
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List

from fastapi import WebSocket, WebSocketDisconnect

from ids_rules import ids_inspect
from inference import get_inference_engine
from response_engine import execute_actions
from schemas import LogBatch, LogEvent, Severity
from websocket_manager import broadcast_alert, broadcast_log_event, register_dashboard, unregister_dashboard

logger = logging.getLogger(__name__)

# Sliding window for stream inference (events per connection)
STREAM_WINDOW = 32


async def handle_ws_logs(ws: WebSocket) -> None:
    """Agent stream: receive log batches, run inference, respond, broadcast alerts."""
    await ws.accept()
    buffer: List[Dict[str, Any]] = []
    engine = get_inference_engine()

    try:
        while True:
            raw = await ws.receive_text()
            data = json.loads(raw)
            events_data = data.get("events", [])
            if isinstance(events_data, dict):
                events_data = [events_data]
            agent_id = data.get("agent_id")
            host_id = data.get("host_id")

            events = [LogEvent(**e) if isinstance(e, dict) else e for e in events_data]
            for e in events:
                evt = e.model_dump(mode="json") if hasattr(e, "model_dump") else e
                buffer.append(evt)
                await broadcast_log_event(evt)

            while len(buffer) > STREAM_WINDOW:
                buffer.pop(0)

            if len(buffer) < 2:
                await ws.send_json({"type": "ack", "risk_score": 0, "message": "buffering"})
                continue

            log_events = [LogEvent(**x) for x in buffer[-STREAM_WINDOW:]]
            risk = engine.run(log_events)
            ids_hits = ids_inspect(log_events)
            if ids_hits and risk.risk_score < 50:
                risk.risk_score = min(100, risk.risk_score + 20)
                risk.reasons = risk.reasons + [f"IDS: {', '.join(ids_hits[:3])}"]

            user_id = log_events[-1].user_id if log_events else None
            session_id = log_events[-1].session_id if log_events else None
            ip_address = None  # WS client IP not always available

            if risk.is_threat:
                actions, alert = execute_actions(
                    risk, log_events, user_id=user_id, host_id=host_id,
                    session_id=session_id, ip_address=ip_address,
                )
                if alert:
                    await broadcast_alert(alert)

            await ws.send_json({
                "type": "risk",
                "risk_score": risk.risk_score,
                "severity": risk.severity.value,
                "is_threat": risk.is_threat,
                "reasons": risk.reasons[:5],
            })
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.exception("ws/logs error: %s", e)
    finally:
        try:
            await ws.close()
        except Exception:
            pass


async def handle_ws_alerts(ws: WebSocket) -> None:
    """Dashboard subscribe: receive real-time alerts. Keepalive via periodic ping."""
    await ws.accept()
    await register_dashboard(ws)
    try:
        while True:
            await asyncio.sleep(30)
            await ws.send_json({"type": "ping"})
    except (WebSocketDisconnect, Exception) as e:
        logger.debug("ws/alerts closed: %s", e)
    finally:
        await unregister_dashboard(ws)
        try:
            await ws.close()
        except Exception:
            pass
