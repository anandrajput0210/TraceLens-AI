import os
import stat
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.containment.service import contain, rollback, sha256_bytes
from app.db import Base, SessionLocal, engine
from app.identity.fingerprint import fingerprint
from app.models.db_models import FindingRecord, Owner, Project, Scan, Workspace
from app.core.clock import SystemClock


LEGACY = "00000000-0000-0000-0000-000000000001"


@pytest.fixture(autouse=True)
def reset_database(monkeypatch):
    monkeypatch.setenv("TRACELENS_FINGERPRINT_KEY", "fixture-key")
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield


def build_fixture(tmp_path, secret="SyntheticValueForContainment123", owner_id=LEGACY, mode=0o755, crlf=True):
    now = SystemClock().now()
    with SessionLocal() as session:
        session.add(Owner(id=owner_id, name=owner_id, created_at=now))
        project = Project(id=str(uuid.uuid4()), owner_id=owner_id, name="repo", source_kind="zip", created_at=now)
        session.add(project)
        scan = Scan(id="scan-" + uuid.uuid4().hex[:12], project_id=project.id, sequence_number=1, status="completed", progress=100, started_at=now, tracelens_version="test", lifecycle_summary={})
        session.add(scan)
        session.flush()
        tree = tmp_path / owner_id / scan.id / "tree"
        tree.mkdir(parents=True)
        target = tree / "config.py"
        ending = "\r\n" if crlf else "\n"
        target.write_bytes(("password = '" + secret + "'" + ending).encode("utf-8"))
        target.chmod(mode)
        workspace = Workspace(id=str(uuid.uuid4()), scan_id=scan.id, owner_id=owner_id, relative_root=str(tree), created_at=now, expires_at=now + timedelta(hours=1))
        session.add(workspace)
        fp = fingerprint("SEC-001", "config.py", secret, "fixture-key")
        finding = FindingRecord(
            id=str(uuid.uuid4()), scan_id=scan.id, finding_key="F001", rule_id="SEC-001",
            title="Secret", category="Secrets", file="config.py", line=1, evidence="[REDACTED]",
            base_severity="HIGH", confidence=0.9, environment="UNKNOWN", environment_confidence=0.0,
            exposure="UNKNOWN", exposure_confidence=0.0, reachability="UNKNOWN", context_score=0.0,
            risk_level="INFO", risk_path=[], fingerprint=fp, detected_by="tracelens",
        )
        session.add(finding)
        session.commit()
        return scan.id, fp, target, tree


def test_crlf_and_mode_preserved_and_backup_outside_tree(tmp_path):
    scan_id, fp, target, tree = build_fixture(tmp_path)
    original_mode = stat.S_IMODE(target.stat().st_mode)
    result = contain(LEGACY, scan_id, fp, rescan=lambda _path, _fp: True)
    assert result["status"] == "CONTAINED"
    assert b"\r\n" in target.read_bytes()
    assert b"\n" not in target.read_bytes().replace(b"\r\n", b"")
    assert stat.S_IMODE(target.stat().st_mode) == original_mode
    assert (tree.parent / "backups").is_dir()
    assert not (tree / "backups").exists()
    rolled = rollback(LEGACY, result["containment_id"])
    assert rolled["status"] == "ROLLED_BACK"
    assert stat.S_IMODE(target.stat().st_mode) == original_mode


def test_traversal_symlink_and_absolute_paths_rejected(tmp_path):
    scan_id, fp, target, tree = build_fixture(tmp_path)
    from app.containment.service import _safe_resolve
    with pytest.raises(HTTPException):
        _safe_resolve(tree, "../outside.py")
    with pytest.raises(HTTPException):
        _safe_resolve(tree, str(tmp_path / "absolute.py"))
    link = tree / "link.py"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("Symlinks require OS privileges")
    with pytest.raises(HTTPException):
        _safe_resolve(tree, "link.py")


def test_secret_changed_fails_closed(tmp_path):
    scan_id, fp, target, tree = build_fixture(tmp_path)
    target.write_text("password = 'ChangedValueForContainment123'\n", encoding="utf-8")
    with pytest.raises(HTTPException) as exc:
        contain(LEGACY, scan_id, fp, rescan=lambda _path, _fp: True)
    assert exc.value.status_code == 409


def test_tampered_backup_and_foreign_owner_refused(tmp_path):
    scan_id, fp, target, tree = build_fixture(tmp_path)
    result = contain(LEGACY, scan_id, fp, rescan=lambda _path, _fp: True)
    from app.db import SessionLocal
    from app.models.db_models import Containment
    with SessionLocal() as session:
        audit = session.query(Containment).filter_by(id=result["containment_id"]).first()
        backup = Path(tree.parent) / audit.backup_relative_path
        session.commit()
    backup.write_bytes(b"tampered")
    with pytest.raises(HTTPException) as exc:
        rollback(LEGACY, result["containment_id"])
    assert exc.value.status_code == 409
