"""
Advanced AI Insider Threat Detection and Response System — Central AI Server.
FastAPI app: REST + WebSocket, async APIs, JWT auth, SOC-style endpoints.
"""

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

from config import get_settings
from routers import auth, logs, alerts, response
from websocket_handlers import handle_ws_logs, handle_ws_alerts


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Startup/shutdown: init inference engine, etc."""
    yield
    # Teardown if needed


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(
        title="Insider Threat SOC API",
        description="Central AI server: logs, inference, alerts, response.",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=s.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    prefix = s.api_prefix
    app.include_router(auth.router, prefix=prefix)
    app.include_router(logs.router, prefix=prefix)
    app.include_router(alerts.router, prefix=prefix)
    app.include_router(response.router, prefix=prefix)

    @app.get("/")
    async def root():
        """Redirect to API docs."""
        return RedirectResponse(url="/docs")

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "insider-threat-soc"}

    @app.websocket("/ws/logs")
    async def ws_logs(ws: WebSocket):
        await handle_ws_logs(ws)

    @app.websocket("/ws/alerts")
    async def ws_alerts(ws: WebSocket):
        await handle_ws_alerts(ws)

    return app


app = create_app()
