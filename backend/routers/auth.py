"""
Auth router: login (JWT), optional RBAC. Used for secure API access.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, OAuth2PasswordRequestForm
from pydantic import BaseModel

from auth import (
    DEMO_USERS,
    create_access_token,
    verify_password,
    get_current_user,
    require_role,
)
from config import get_settings
from schemas import Token, TokenData, User

router = APIRouter(prefix="/auth", tags=["auth"])
bearer = HTTPBearer(auto_error=False)


class LoginForm(BaseModel):
    username: str
    password: str


@router.post("/login", response_model=Token)
async def login(form: OAuth2PasswordRequestForm = Depends()):
    """
    Login with username/password (form). Returns JWT for Authorization header.
    Demo: admin/admin123, analyst/analyst123, viewer/viewer123.
    """
    user = DEMO_USERS.get(form.username)
    if not user or not verify_password(form.password, user["password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": form.username, "role": user["role"]})
    return Token(access_token=token, token_type="bearer", role=user["role"])


@router.post("/login/json", response_model=Token)
async def login_json(body: LoginForm):
    """Login via JSON body (for dashboard/frontend)."""
    user = DEMO_USERS.get(body.username)
    if not user or not verify_password(body.password, user["password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": body.username, "role": user["role"]})
    return Token(access_token=token, token_type="bearer", role=user["role"])


@router.get("/me", response_model=User)
async def me(user: TokenData = Depends(get_current_user)):
    """Current user info (requires valid JWT)."""
    return User(username=user.username, role=user.role)


@router.get("/admin-only")
async def admin_only(user: TokenData = Depends(require_role("admin"))):
    """Example RBAC: admin only."""
    return {"message": f"Hello admin {user.username}"}
