"""
JWT auth and RBAC (Admin, Analyst, Viewer). Used for secure API access.
Uses bcrypt directly (passlib incompatible with newer bcrypt).
"""

from datetime import datetime, timedelta
from typing import Optional

import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, OAuth2PasswordBearer
from jose import JWTError, jwt

from config import get_settings
from schemas import TokenData

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)


def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


# In-memory users for demo. In production use DB.
DEMO_USERS = {
    "admin": {"password": _hash_password("admin123"), "role": "admin"},
    "analyst": {"password": _hash_password("analyst123"), "role": "analyst"},
    "viewer": {"password": _hash_password("viewer123"), "role": "viewer"},
}


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    s = get_settings()
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=s.access_token_expire_minutes))
    to_encode["exp"] = expire
    return jwt.encode(to_encode, s.jwt_secret, algorithm=s.jwt_algorithm)


def decode_token(token: str) -> Optional[TokenData]:
    s = get_settings()
    try:
        payload = jwt.decode(token, s.jwt_secret, algorithms=[s.jwt_algorithm])
        username: str = payload.get("sub")
        role: str = payload.get("role", "viewer")
        if username is None:
            return None
        return TokenData(username=username, role=role)
    except JWTError:
        return None


async def get_current_user(
    cred: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> TokenData:
    if cred is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = cred.credentials
    data = decode_token(token)
    if data is None:
        raise HTTPException(status_code=401, detail="Invalid token")
    return data


async def get_current_user_optional(
    cred: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Optional[TokenData]:
    if cred is None:
        return None
    return decode_token(cred.credentials)


def require_role(*allowed: str):
    """Dependency: require user role in allowed set."""
    async def _check(user: TokenData = Depends(get_current_user)):
        if user.role not in allowed:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user
    return _check
