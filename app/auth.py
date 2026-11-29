import os
import datetime
from typing import Optional
import bcrypt
import jwt
from fastapi import HTTPException, Depends, Header, Cookie
from app.db import get

JWT_SECRET = os.getenv("JWT_SECRET", "fms-dev-secret-change-in-production")
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_HOURS = int(os.getenv("JWT_EXPIRATION_HOURS", "24"))
COOKIE_NAME = "fms_session"
SAFE_USER_COLS = (
    "user_id, employee_id, first_name, last_name, email, phone, "
    "role_id, department_id, status, created_at, updated_at"
)


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=10)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8").replace("$2a$", "$2b$")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return password == password_hash


def create_access_token(user: dict) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": str(user["user_id"]),
        "email": user["email"],
        "role_id": user["role_id"],
        "iat": now,
        "exp": now + datetime.timedelta(hours=JWT_EXPIRATION_HOURS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def _extract_token(authorization: Optional[str], fms_session: Optional[str]) -> Optional[str]:
    if authorization and authorization.startswith("Bearer "):
        return authorization.split(" ", 1)[1].strip()
    if fms_session:
        return fms_session.strip()
    return None


def _resolve_user_from_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = int(payload["sub"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session expired. Please sign in again.")
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid authentication token")

    user = get(f"SELECT {SAFE_USER_COLS} FROM users WHERE user_id = %s", [user_id])
    if not user:
        raise HTTPException(status_code=401, detail="User account no longer exists")
    if user["status"] == "Inactive":
        raise HTTPException(status_code=403, detail="Account is deactivated")
    return user


def get_current_user(
    authorization: Optional[str] = Header(None),
    fms_session: Optional[str] = Cookie(None),
) -> dict:
    token = _extract_token(authorization, fms_session)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    return _resolve_user_from_token(token)


def get_optional_web_user(
    fms_session: Optional[str] = Cookie(None),
) -> Optional[dict]:
    if not fms_session:
        return None
    try:
        return _resolve_user_from_token(fms_session)
    except HTTPException:
        return None


def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if current_user.get("role_id") != 1:
        raise HTTPException(status_code=403, detail="Administrator privileges required")
    return current_user
