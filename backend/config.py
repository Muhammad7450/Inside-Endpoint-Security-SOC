"""
Backend configuration. Uses env vars with safe defaults for local/exhibition runs.
"""

import os
from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    jwt_secret: str = os.getenv("JWT_SECRET", "your-super-secret-key-change-in-prod")
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60 * 24  # 24h
    model_path: str = os.getenv("MODEL_PATH", os.path.join(os.path.dirname(__file__), "..", "ai_models", "checkpoints"))
    api_prefix: str = "/api/v1"
    cors_origins: list = ["http://localhost:3000", "http://127.0.0.1:3000", "http://frontend:3000"]

    class Config:
        env_file = ".env"
        extra = "ignore"


@lru_cache
def get_settings() -> Settings:
    return Settings()
