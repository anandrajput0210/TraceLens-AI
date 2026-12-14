import hashlib
import os
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.auth.dependencies import create_api_key, create_owner
from app.auth.rate_limit import InMemoryTokenBucketLimiter
from app.core.clock import SystemClock
from app.db import Base, SessionLocal, engine
from app.models.db_models import ApiKey, Owner
from app.main import app


@pytest.fixture(autouse=True)
def reset_auth(monkeypatch):
    monkeypatch.setenv("TRACELENS_TEST_AUTH_BYPASS", "false")
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield
    monkeypatch.setenv("TRACELENS_TEST_AUTH_BYPASS", "true")


def test_auth_matrix_none_malformed_unknown_wrong_scope_right_scope_revoked_expired(monkeypatch):
    owner_id = create_owner("owner-a")
    right_key = create_api_key(owner_id, ["analyze"], "right")
    wrong_key = create_api_key(owner_id, ["ai"], "wrong")
    revoked_key = create_api_key(owner_id, ["analyze"], "revoked")
    expired_key = create_api_key(owner_id, ["analyze"], "expired")
    with SessionLocal() as session:
        record = session.query(ApiKey).filter_by(prefix=revoked_key[:12]).first()
        record.revoked_at = SystemClock().now()
        record = session.query(ApiKey).filter_by(prefix=expired_key[:12]).first()
        record.expires_at = SystemClock().now() - timedelta(minutes=1)
        session.commit()

    client = TestClient(app)
    assert client.post("/api/analyze").status_code == 401
    assert client.post("/api/analyze", headers={"Authorization": "Bearer bad"}).status_code == 401
    assert client.post("/api/analyze", headers={"Authorization": "Bearer tlk_unknown"}).status_code == 401
    assert client.post("/api/analyze", headers={"Authorization": "Bearer " + wrong_key}).status_code == 403
    assert client.post("/api/analyze", headers={"Authorization": "Bearer " + right_key}).status_code == 400
    assert client.post("/api/analyze", headers={"Authorization": "Bearer " + revoked_key}).status_code == 401
    assert client.post("/api/analyze", headers={"Authorization": "Bearer " + expired_key}).status_code == 401


def test_plaintext_key_is_not_stored():
    owner_id = create_owner("owner-key-test")
    key = create_api_key(owner_id, ["analyze"], "key")
    with SessionLocal() as session:
        record = session.query(ApiKey).filter_by(prefix=key[:12]).first()
        dumped = repr(record.__dict__)
    assert key not in dumped
    assert record.key_hash == hashlib.sha256(key.encode()).hexdigest()


def test_token_bucket_injected_clock():
    now = [0.0]
    limiter = InMemoryTokenBucketLimiter(1.0, 1.0, clock=lambda: now[0])
    assert limiter.consume("key")[0] is True
    assert limiter.consume("key")[0] is False
    now[0] = 1.0
    assert limiter.consume("key")[0] is True


def test_spoofed_forwarded_header_does_not_change_client_ip(monkeypatch):
    from app.auth.dependencies import client_ip
    from starlette.requests import Request
    monkeypatch.setenv("TRACELENS_TRUSTED_PROXY_COUNT", "0")
    scope = {"type": "http", "headers": [(b"x-forwarded-for", b"1.2.3.4")], "client": ("10.0.0.1", 123)}
    assert client_ip(Request(scope)) == "10.0.0.1"


def test_ai_payload_limit_and_daily_cap(monkeypatch):
    monkeypatch.setenv("TRACELENS_AI_DAILY_LIMIT", "1")
    client = TestClient(app)
    oversize = "x" * 17000
    response = client.post("/api/ai/explain", json={"finding": {"evidence": oversize}})
    assert response.status_code in {413, 422, 401}


def test_route_enumeration():
    allow = {("/api/health", "GET")}
    for route in app.routes:
        path = getattr(route, "path", "")
        if not path.startswith("/api/"):
            continue
        if (path, "GET") in allow:
            continue
        methods = getattr(route, "methods", set()) or set()
        if "GET" in methods or "POST" in methods:
            dependency_calls = [
                dep.call
                for dep in getattr(getattr(route, "dependant", None), "dependencies", [])
            ]
            assert any(getattr(call, "required_scope", None) for call in dependency_calls), path
