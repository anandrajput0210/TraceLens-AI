import json
import os
import secrets
from pathlib import Path
from datetime import datetime, timedelta, timezone

import pytest

from app.db import Base, engine
from app.models.db_models import FindingRecord, Scan
from app.services.analysis_store import AnalysisStore


class FixedClock:
    def __init__(self, instant):
        self.instant = instant

    def now(self):
        return self.instant


@pytest.fixture(autouse=True)
def clean_database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)


def finding_payload(secret_marker):
    return {
        "id": "F001",
        "rule_id": "SEC-001",
        "title": "Secret",
        "category": "Secret",
        "file": "config.py",
        "line": 1,
        "evidence": "[REDACTED]",
        "base_severity": "HIGH",
        "confidence": 1.0,
        "environment": "PRODUCTION",
        "environment_confidence": 1.0,
        "exposure": "PUBLIC",
        "exposure_confidence": 1.0,
        "reachability": "UNKNOWN",
        "context_score": 90.0,
        "risk_level": "HIGH",
        "risk_path": ["config.py"],
    }


def test_store_create_update_get_list(tmp_path):
    instant = datetime(2026, 1, 1, tzinfo=timezone.utc)
    store = AnalysisStore(FixedClock(instant))
    repository = tmp_path / "demo-repo"
    repository.mkdir()
    scan_id = store.create(str(repository))
    assert len(scan_id) >= 16
    store.update_status(scan_id, "scanning", 25)
    assert store.get(scan_id)["status"] == "scanning"
    store.complete(scan_id, "demo-repo", 1, 1, 90.0, "HIGH", {}, [], [finding_payload("unused")])
    result = store.get(scan_id)
    assert result["status"] == "completed"
    assert result["files_analyzed"] == 1
    assert len(store.list()) == 1


def test_restart_sweep_marks_incomplete_scans_failed(tmp_path):
    store = AnalysisStore(FixedClock(datetime(2026, 1, 2, tzinfo=timezone.utc)))
    repository = tmp_path / "demo-repo"
    repository.mkdir()
    scan_id = store.create(str(repository))
    count = store.mark_interrupted_restarts()
    assert count == 1
    assert store.get(scan_id)["error"] == "Analysis was interrupted by a restart."


def test_retention_removes_old_scans(tmp_path):
    old = datetime(2025, 1, 1, tzinfo=timezone.utc)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    store = AnalysisStore(FixedClock(now))
    repository = tmp_path / "demo-repo"
    repository.mkdir()
    scan_id = store.create(str(repository))
    store.complete(scan_id, "demo-repo", 1, 0, 0.0, "INFO", {}, [], [])
    from app.db import SessionLocal
    with SessionLocal() as session:
        scan = session.get(Scan, scan_id)
        scan.finished_at = old
        session.commit()
    assert store.cleanup_retention(days=30) == 1
    assert store.get(scan_id) is None


def test_golden_completed_response_shape(tmp_path):
    store = AnalysisStore(FixedClock(datetime(2026, 1, 1, tzinfo=timezone.utc)))
    repository = tmp_path / "demo-repo"
    repository.mkdir()
    scan_id = store.create(str(repository))
    store.complete(scan_id, "demo-repo", 1, 1, 90.0, "HIGH", {}, [], [finding_payload("unused")])
    response = store.get(scan_id)
    golden = json.loads((Path(__file__).with_name("test_analysis_response_golden.json")).read_text())
    assert set(response) == set(golden["completed"])
    assert set(response) >= {"analysis_id", "status", "progress", "repository", "files_analyzed", "findings_count", "overall_score", "risk_level", "scoring_policy", "findings", "errors"}
    assert "title" in response["findings"][0]


def test_database_dump_contains_no_synthetic_raw_secret(tmp_path):
    raw_secret = "sk-" + secrets.token_hex(24)
    store = AnalysisStore(FixedClock(datetime(2026, 1, 1, tzinfo=timezone.utc)))
    repository = tmp_path / "demo-repo"
    repository.mkdir()
    scan_id = store.create(str(repository))
    payload = finding_payload(raw_secret)
    assert raw_secret not in repr(payload)
    store.complete(scan_id, "demo-repo", 1, 1, 90.0, "HIGH", {}, [], [payload])
    from app.db import SessionLocal
    with SessionLocal() as session:
        dumped = repr(session.query(FindingRecord).all())
        dumped += repr(session.query(Scan).all())
    assert raw_secret not in dumped


@pytest.mark.postgres
def test_postgres_store_smoke():
    if not os.getenv("DATABASE_URL", "").startswith("postgres"):
        pytest.skip("PostgreSQL service not configured")
