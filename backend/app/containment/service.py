from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
import threading
import uuid
from pathlib import Path
from datetime import timezone

from fastapi import HTTPException

from app.core.clock import SystemClock
from app.db import SessionLocal
from app.identity.fingerprint import fingerprint
from app.models.db_models import Containment, FindingRecord, Workspace
from app.scanner.engine import ScannerEngine
from app.services.repository_service import discover_files


_locks: dict[str, threading.RLock] = {}
_locks_guard = threading.Lock()


def _lock_for(path: str) -> threading.RLock:
    with _locks_guard:
        return _locks.setdefault(path, threading.RLock())


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _safe_resolve(root: Path, relative_path: str) -> Path:
    if not isinstance(relative_path, str) or not relative_path or Path(relative_path).is_absolute():
        raise HTTPException(status_code=400, detail="Invalid retained workspace path.")
    root_resolved = root.resolve(strict=True)
    candidate = (root / relative_path).resolve(strict=False)
    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        raise HTTPException(status_code=400, detail="Finding path escapes the retained workspace.")
    current = root_resolved
    for component in Path(relative_path).parts:
        current = current / component
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="Retained file not found.")
        if stat.S_ISLNK(mode):
            raise HTTPException(status_code=400, detail="Symlinks are not allowed in retained workspaces.")
    if not candidate.is_file() or candidate.is_symlink():
        raise HTTPException(status_code=400, detail="Target is not a regular file.")
    return candidate


def _candidate_secrets(line: str) -> list[str]:
    patterns = [
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bgh[pousr]_[A-Za-z0-9_]{20,255}\b",
        r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
        r"""["']([A-Za-z0-9_\-+/=]{20,})["']""",
        r"""\b(?:password|passwd|pwd|secret)\b\s*[:=]\s*["']?([^\s"'#;,]{6,})""",
    ]
    found = []
    for pattern in patterns:
        for match in re.finditer(pattern, line, re.IGNORECASE):
            found.append(match.group(1) if match.lastindex else match.group(0))
    unique = list(dict.fromkeys(found))
    return unique


def contain(owner_id: str, scan_id: str, target_fingerprint: str, replacement: str | None = None, rescan=None) -> dict:
    replacement = replacement or os.getenv("TRACELENS_REPLACEMENT_TOKEN", "REDACTED_BY_TRACELENS")
    key = os.getenv("TRACELENS_FINGERPRINT_KEY")
    if not key:
        raise HTTPException(status_code=503, detail="Fingerprint key is not configured.")
    with SessionLocal() as session:
        workspace = session.query(Workspace).filter_by(scan_id=scan_id, owner_id=owner_id).first()
        finding = session.query(FindingRecord).filter_by(scan_id=scan_id).all()
        record = next((item for item in finding if item.fingerprint == target_fingerprint), None)
        if workspace is None or record is None:
            raise HTTPException(status_code=404, detail="Finding or retained workspace not found.")
        root = Path(workspace.relative_root)
        expires_at = workspace.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if SystemClock().now() >= expires_at:
            raise HTTPException(status_code=404, detail="Retained workspace expired.")
        relative_path = record.file

    target = _safe_resolve(root, relative_path)
    lock = _lock_for(str(target))
    with lock:
        original_bytes = target.read_bytes()
        try:
            text = original_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(status_code=400, detail="Binary or non-UTF-8 files cannot be contained.")
        if b"\x00" in original_bytes:
            raise HTTPException(status_code=400, detail="Binary files cannot be contained.")
        lines = text.splitlines(keepends=True)
        if record.line < 1 or record.line > len(lines):
            raise HTTPException(status_code=409, detail="Finding line no longer exists.")
        line = lines[record.line - 1]
        candidates = _candidate_secrets(line)
        matching = [candidate for candidate in candidates if fingerprint(record.rule_id, relative_path, candidate, key) == target_fingerprint]
        if len(matching) != 1:
            raise HTTPException(status_code=409, detail="Could not uniquely recover the target secret; containment refused.")
        secret = matching[0]
        secret_bytes = secret.encode("utf-8")
        if line.encode("utf-8").count(secret_bytes) != 1:
            raise HTTPException(status_code=409, detail="Target occurrence is ambiguous.")

        original_mode = stat.S_IMODE(target.stat().st_mode)
        original_sha = sha256_bytes(original_bytes)
        workspace_root = root.parent
        backup_dir = workspace_root / "backups"
        backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        backup_dir.chmod(0o700)
        backup_path = backup_dir / f"{uuid.uuid4().hex}.bak"
        backup_path.write_bytes(original_bytes)
        backup_path.chmod(0o600)

        new_line = line.replace(secret, replacement, 1)
        lines[record.line - 1] = new_line
        new_bytes = "".join(lines).encode("utf-8")
        new_sha = sha256_bytes(new_bytes)

        temp_fd, temp_name = tempfile.mkstemp(prefix=".tracelens-", dir=str(target.parent))
        try:
            with os.fdopen(temp_fd, "wb") as temp:
                temp.write(new_bytes)
                temp.flush()
                os.fsync(temp.fileno())
            os.chmod(temp_name, original_mode)
            os.replace(temp_name, target)
        except Exception as error:
            raise HTTPException(status_code=500, detail="Could not apply containment.") from error

        verified = sha256_bytes(target.read_bytes()) == new_sha
        if rescan is not None:
            try:
                verified = verified and bool(rescan(str(target), target_fingerprint))
            except Exception:
                verified = False
        else:
            try:
                files = discover_files(str(root))
                findings = ScannerEngine().scan_repository(str(root), files)
                target_fp_present = any(f.fingerprint == target_fingerprint for f in findings)
                target_file_findings = [f for f in findings if f.file.replace("\\", "/") == relative_path]
                no_new = all(f.fingerprint == target_fingerprint or f.fingerprint is None for f in target_file_findings)
                verified = verified and not target_fp_present and no_new
            except Exception:
                verified = False

        containment_id = str(uuid.uuid4())
        now = SystemClock().now()
        if not verified:
            target.write_bytes(original_bytes)
            target.chmod(original_mode)
            status = "ROLLED_BACK"
            reason = "Containment verification failed; original bytes restored."
            final_new_sha = original_sha
        else:
            status = "CONTAINED"
            reason = "Contained in retained copy only; rotate the original secret."
            final_new_sha = new_sha

        with SessionLocal() as session:
            audit = Containment(
                id=containment_id,
                owner_id=owner_id,
                scan_id=scan_id,
                fingerprint=target_fingerprint,
                relative_path=relative_path,
                action="replace",
                status=status,
                original_sha256=original_sha,
                new_sha256=final_new_sha,
                created_at=now,
                finished_at=now,
                reason=reason,
                backup_relative_path=str(backup_path.relative_to(workspace_root)),
                original_mode=original_mode,
            )
            session.add(audit)
            session.commit()
        return {
            "containment_id": containment_id,
            "status": status,
            "rotation_required": True,
            "message": "This edits the retained copy only. The secret still exists in the original repository history and must be rotated.",
        }


def rollback(owner_id: str, containment_id: str) -> dict:
    with SessionLocal() as session:
        audit = session.query(Containment).filter_by(id=containment_id, owner_id=owner_id).first()
        if audit is None:
            raise HTTPException(status_code=404, detail="Containment not found.")
        if audit.status == "ROLLED_BACK":
            return {
                "containment_id": containment_id,
                "status": "ROLLED_BACK",
                "rotation_required": True,
                "message": "This edits the retained copy only. The secret still exists in the original repository history and must be rotated.",
            }
        workspace = session.query(Workspace).filter_by(scan_id=audit.scan_id, owner_id=owner_id).first()
        if workspace is None:
            raise HTTPException(status_code=404, detail="Retained workspace not found.")
        root = Path(workspace.relative_root)
        workspace_root = root.parent
        relative_path = audit.relative_path
        backup_relative = audit.backup_relative_path

    target = _safe_resolve(root, relative_path)
    lock = _lock_for(str(target))
    with lock:
        if audit.status == "CONTAINED" and sha256_bytes(target.read_bytes()) != audit.new_sha256:
            raise HTTPException(status_code=409, detail="File changed after containment.")
        if not backup_relative:
            raise HTTPException(status_code=409, detail="Rollback backup is missing.")
        backup = (workspace_root / backup_relative).resolve(strict=False)
        try:
            backup.relative_to(workspace_root.resolve(strict=True))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid rollback backup path.")
        if not backup.is_file() or backup.is_symlink():
            raise HTTPException(status_code=409, detail="Rollback backup is missing or unsafe.")
        backup_bytes = backup.read_bytes()
        if sha256_bytes(backup_bytes) != audit.original_sha256:
            raise HTTPException(status_code=409, detail="Backup integrity check failed.")
        original_mode = audit.original_mode if audit.original_mode is not None else stat.S_IMODE(target.stat().st_mode)
        temp_fd, temp_name = tempfile.mkstemp(prefix=".tracelens-rollback-", dir=str(target.parent))
        try:
            with os.fdopen(temp_fd, "wb") as temp:
                temp.write(backup_bytes)
                temp.flush()
                os.fsync(temp.fileno())
            os.chmod(temp_name, original_mode)
            os.replace(temp_name, target)
        except Exception as error:
            raise HTTPException(status_code=500, detail="Could not restore the original file.") from error
        if sha256_bytes(target.read_bytes()) != audit.original_sha256:
            raise HTTPException(status_code=500, detail="Rollback verification failed.")
        now = SystemClock().now()
        with SessionLocal() as session:
            audit = session.query(Containment).filter_by(id=containment_id, owner_id=owner_id).first()
            audit.status = "ROLLED_BACK"
            audit.finished_at = now
            audit.reason = "Restored original retained-copy bytes."
            session.commit()
    return {
        "containment_id": containment_id,
        "status": "ROLLED_BACK",
        "rotation_required": True,
        "message": "This edits the retained copy only. The secret still exists in the original repository history and must be rotated.",
    }
