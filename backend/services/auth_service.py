"""Password, session, and API-key helpers. Raw API keys are never stored."""

import base64
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy.orm import Session

from database import ApiKey, User

PASSWORD_ITERATIONS = 310_000
SESSION_TTL_HOURS = 24 * 7


def _secret() -> bytes:
    secret = os.getenv("AUTH_SECRET", "").strip()
    if not secret:
        raise HTTPException(status_code=503, detail="AUTH_SECRET is not configured.")
    return secret.encode("utf-8")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(PASSWORD_ITERATIONS, base64.urlsafe_b64encode(salt).decode("ascii"), base64.urlsafe_b64encode(digest).decode("ascii"))


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, rounds, salt_b64, digest_b64 = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), base64.urlsafe_b64decode(salt_b64), int(rounds))
        return hmac.compare_digest(candidate, base64.urlsafe_b64decode(digest_b64))
    except (ValueError, TypeError):
        return False


def issue_api_key() -> tuple[str, str, str]:
    raw_key = "url_live_" + secrets.token_urlsafe(32)
    return raw_key, hashlib.sha256(raw_key.encode("utf-8")).hexdigest(), raw_key[:17]


def create_session_token(user: User) -> str:
    payload = {"sub": user.id, "name": user.name, "exp": int((datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)).timestamp())}
    encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=")
    signature = hmac.new(_secret(), encoded, hashlib.sha256).digest()
    return encoded.decode() + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()


def validate_api_key(db: Session, raw_key: str) -> User:
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    record = db.query(ApiKey).filter(ApiKey.key_hash == key_hash).first()
    if record is None:
        raise HTTPException(status_code=401, detail="Invalid API key.")
    record.last_used_at = datetime.utcnow()
    db.commit()
    return record.user
