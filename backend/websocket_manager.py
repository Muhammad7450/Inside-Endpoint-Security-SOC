"""
WebSocket manager: dashboard connections and broadcast. Used for real-time alerts.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List, Set

logger = logging.getLogger(__name__)

# Dashboard WS connections (subscribed to alerts)
_dashboard_connections: Set[Any] = set()
_lock = asyncio.Lock()


async def register_dashboard(ws: Any) -> None:
    async with _lock:
        _dashboard_connections.add(ws)
    logger.info("Dashboard WS connected; total=%d", len(_dashboard_connections))


async def unregister_dashboard(ws: Any) -> None:
    async with _lock:
        _dashboard_connections.discard(ws)
    logger.info("Dashboard WS disconnected; total=%d", len(_dashboard_connections))


async def broadcast_alert(alert: Dict[str, Any]) -> None:
    """Push new alert to all dashboard WebSocket connections."""
    payload = json.dumps({"type": "alert", "payload": alert})
    async with _lock:
        targets = list(_dashboard_connections)
    dead = []
    for ws in targets:
        try:
            await ws.send_text(payload)
        except Exception as e:
            logger.warning("Broadcast to dashboard failed: %s", e)
            dead.append(ws)
    async with _lock:
        for ws in dead:
            _dashboard_connections.discard(ws)


async def broadcast_log_event(evt: Dict[str, Any]) -> None:
    """Push live log event to dashboard (for log stream view)."""
    payload = json.dumps({"type": "log", "payload": evt})
    async with _lock:
        targets = list(_dashboard_connections)
    dead = []
    for ws in targets:
        try:
            await ws.send_text(payload)
        except Exception as e:
            dead.append(ws)
    async with _lock:
        for w in dead:
            _dashboard_connections.discard(w)
