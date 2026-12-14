import hashlib
import hmac
import os
import secrets
import uuid
from datetime import timezone

from fastapi import Depends, Header, HTTPException, Request

from app.core.clock import SystemClock
from app.db import SessionLocal
from app.models.db_models import ApiKey, Owner
from app.auth.rate_limit import InMemoryTokenBucketLimiter


FAILED_AUTH_LIMITER = InMemoryTokenBucketLimiter(capacity=20.0, refill_per_second=20 / 60)
PER_KEY_LIMITERS = {
    "analyze": InMemoryTokenBucketLimiter(capacity=10.0, refill_per_second=10 / 60),
    "ai": InMemoryTokenBucketLimiter(capacity=20.0, refill_per_second=20 / 60),
    "fix": InMemoryTokenBucketLimiter(capacity=10.0, refill_per_second=10 / 60),
}


def client_ip(request: Request) -> str:
    trusted_hops = int(os.getenv("TRACELENS_TRUSTED_PROXY_COUNT", "0"))
    if trusted_hops > 0:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            hops = [item.strip() for item in forwarded.split(",") if item.strip()]
            index = len(hops) - trusted_hops - 1
            if index >= 0:
                return hops[index]
    return request.client.host if request.client else "unknown"


def _unauthorized():
    raise HTTPException(
        status_code=401,
        detail="Invalid or missing API key.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _fail_auth(request: Request):
    allowed, retry = FAILED_AUTH_LIMITER.consume(client_ip(request))
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many failed authentication attempts.", headers={"Retry-After": str(retry)})
    _unauthorized()


def create_owner(name: str) -> str:
    now = SystemClock().now()
    owner_id = str(uuid.uuid4())
    with SessionLocal() as session:
        owner = Owner(id=owner_id, name=name, created_at=now)
        session.add(owner)
        session.commit()
    return owner_id


def create_api_key(owner_id: str, scopes: list[str], label: str) -> str:
    key = "tlk_" + secrets.token_urlsafe(32)
    key_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()
    prefix = key[:12]
    now = SystemClock().now()
    with SessionLocal() as session:
        record = ApiKey(
            id=str(uuid.uuid4()),
            owner_id=owner_id,
            prefix=prefix,
            key_hash=key_hash,
            scopes=scopes,
            label=label,
            created_at=now,
        )
        session.add(record)
        session.commit()
    return key


def require_scope(scope: str):
    def dependency(request: Request, authorization: str | None = Header(default=None)):
        if os.getenv("TRACELENS_TEST_AUTH_BYPASS", "false").lower() == "true":
            return {"owner_id": "00000000-0000-0000-0000-000000000001", "scopes": [scope, "analyze", "ai", "history", "fix"]}
        if not authorization or not authorization.startswith("Bearer ") or len(authorization) <= 7:
            _fail_auth(request)
        supplied = authorization[7:].strip()
        if not supplied.startswith("tlk_"):
            _fail_auth(request)
        prefix = supplied[:12]
        supplied_hash = hashlib.sha256(supplied.encode("utf-8")).hexdigest()
        now = SystemClock().now()
        with SessionLocal() as session:
            record = session.query(ApiKey).filter_by(prefix=prefix).first()
            if record is None:
                _fail_auth(request)
            if not hmac.compare_digest(record.key_hash, supplied_hash):
                _fail_auth(request)
            if record.revoked_at is not None:
                _fail_auth(request)
            if record.expires_at is not None:
                expires_at = record.expires_at
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                if expires_at <= now:
                    _fail_auth(request)
            if scope not in (record.scopes or []):
                raise HTTPException(status_code=403, detail="API key lacks required scope.")
            limiter = PER_KEY_LIMITERS.get(scope)
            if limiter is not None:
                allowed, retry = limiter.consume(record.key_hash)
                if not allowed:
                    raise HTTPException(status_code=429, detail="Rate limit exceeded.", headers={"Retry-After": str(retry)})
            record.last_used_at = now
            session.commit()
            return {"owner_id": record.owner_id, "scopes": record.scopes}
    dependency.required_scope = scope
    return dependency
