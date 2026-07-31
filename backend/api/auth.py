from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from database import ApiKey, User, get_db
from services.auth_service import create_session_token, hash_password, issue_api_key, verify_password

router = APIRouter(prefix="/auth", tags=["Authentication"])


class SignupRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=1, max_length=128)


def _normalise_email(email: str) -> str:
    email = email.strip().lower()
    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    return email


def _response(user: User, token: str, api_key: str | None = None):
    data = {"token": token, "user": {"name": user.name, "email": user.email}}
    if api_key:
        data["api_key"] = api_key
        data["api_key_notice"] = "Copy this API key now. It is only shown once."
    return data


@router.post("/signup", status_code=status.HTTP_201_CREATED)
def signup(payload: SignupRequest, db: Session = Depends(get_db)):
    email = _normalise_email(payload.email)
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    user = User(name=payload.name.strip(), email=email, password_hash=hash_password(payload.password))
    raw_key, key_hash, key_prefix = issue_api_key()
    db.add(user)
    db.flush()
    db.add(ApiKey(user_id=user.id, key_hash=key_hash, key_prefix=key_prefix, raw_key=raw_key))
    db.commit()
    db.refresh(user)
    return _response(user, create_session_token(user), raw_key)


@router.post("/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    email = _normalise_email(payload.email)
    user = db.query(User).filter(User.email == email).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    
    # Get the user's API key if it exists
    api_key_obj = db.query(ApiKey).filter(ApiKey.user_id == user.id).first()
    raw_key = api_key_obj.raw_key if api_key_obj else None
    
    return _response(user, create_session_token(user), raw_key)
