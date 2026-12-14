from __future__ import annotations

import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.core.clock import Clock, SystemClock
from app.db import SessionLocal
from app.models.db_models import FindingRecord, Owner, Project, Scan


LEGACY_OWNER_ID = "00000000-0000-0000-0000-000000000001"


class AnalysisStore:
    def __init__(self, clock: Clock | None = None):
        self.clock = clock or SystemClock()

    def _owner(self, session, owner_id: str = LEGACY_OWNER_ID) -> Owner:
        owner = session.get(Owner, owner_id)
        if owner is None:
            owner = Owner(id=owner_id, name="legacy", created_at=self.clock.now())
            session.add(owner)
            session.flush()
        return owner

    def create(self, repository_path: str, owner_id: str = LEGACY_OWNER_ID, source_kind: str = "zip") -> str:
        repository_name = Path(repository_path).name
        now = self.clock.now()
        with SessionLocal() as session:
            self._owner(session, owner_id)
            project = session.query(Project).filter_by(owner_id=owner_id, name=repository_name).first()
            if project is None:
                project = Project(
                    id=str(uuid.uuid4()),
                    owner_id=owner_id,
                    name=repository_name,
                    source_kind=source_kind,
                    github_url=None,
                    created_at=now,
                )
                session.add(project)
                session.flush()
            sequence = session.query(Scan).filter_by(project_id=project.id).count() + 1
            scan_id = secrets.token_urlsafe(16)
            scan = Scan(
                id=scan_id,
                project_id=project.id,
                sequence_number=sequence,
                status="queued",
                progress=0,
                started_at=now,
                tracelens_version="0.1.0",
            )
            session.add(scan)
            session.commit()
        return scan_id

    def update_status(self, scan_id: str, status: str, progress: int, error: str | None = None) -> None:
        now = self.clock.now()
        with SessionLocal() as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                return
            scan.status = status
            scan.progress = progress
            if error is not None:
                scan.error = error
            if status in {"completed", "partial", "failed"}:
                scan.finished_at = now
            session.commit()

    def complete(self, scan_id: str, repository_name: str, files_analyzed: int, findings_count: int,
                 overall_score: float, risk_level: str, scoring_policy: dict, scanner_errors: list,
                 finding_payloads: list[dict], status: str = "completed") -> None:
        now = self.clock.now()
        with SessionLocal() as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                return
            scan.status = status
            scan.progress = 100
            scan.files_analyzed = files_analyzed
            scan.findings_count = findings_count
            scan.overall_score = overall_score
            scan.risk_level = risk_level
            scan.scoring_policy = scoring_policy
            scan.scanner_errors = scanner_errors
            scan.finished_at = now
            for payload in finding_payloads:
                record = FindingRecord(
                    id=str(uuid.uuid4()),
                    scan_id=scan_id,
                    finding_key=payload["id"],
                    rule_id=payload["rule_id"],
                    title=payload["title"],
                    category=payload["category"],
                    file=payload["file"],
                    line=payload["line"],
                    evidence=payload["evidence"],
                    base_severity=payload["base_severity"],
                    confidence=payload["confidence"],
                    environment=payload["environment"],
                    environment_confidence=payload["environment_confidence"],
                    exposure=payload["exposure"],
                    exposure_confidence=payload["exposure_confidence"],
                    reachability=payload["reachability"],
                    context_score=payload["context_score"],
                    risk_level=payload["risk_level"],
                    risk_path=payload["risk_path"],
                    fingerprint=payload.get("fingerprint"),
                    detected_by=payload.get("detected_by", "tracelens"),
                )
                session.add(record)
            session.commit()

    def get(self, scan_id: str) -> dict | None:
        with SessionLocal() as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                return None
            project = session.get(Project, scan.project_id)
            base = {
                "analysis_id": scan.id,
                "status": scan.status,
                "progress": scan.progress,
                "repository": project.name if project else "",
            }
            if scan.status in {"queued", "scanning", "analyzing"}:
                return base
            if scan.status == "failed":
                base["progress"] = scan.progress
                base["error"] = scan.error or "Analysis failed."
                return base
            base.update({
                "files_analyzed": scan.files_analyzed or 0,
                "findings_count": scan.findings_count or 0,
                "overall_score": scan.overall_score or 0.0,
                "risk_level": scan.risk_level or "INFO",
                "scoring_policy": scan.scoring_policy or {},
                "findings": [],
                "errors": scan.scanner_errors or [],
            })
            records = session.query(FindingRecord).filter_by(scan_id=scan.id).all()
            for record in records:
                base["findings"].append({
                    "id": record.finding_key,
                    "rule_id": record.rule_id,
                    "title": record.title,
                    "category": record.category,
                    "file": record.file,
                    "line": record.line,
                    "evidence": record.evidence,
                    "base_severity": record.base_severity,
                    "confidence": record.confidence,
                    "environment": record.environment,
                    "environment_confidence": record.environment_confidence,
                    "exposure": record.exposure,
                    "exposure_confidence": record.exposure_confidence,
                    "reachability": record.reachability,
                    "context_score": record.context_score,
                    "risk_level": record.risk_level,
                    "risk_path": record.risk_path,
                    "fingerprint": record.fingerprint,
                    "detected_by": record.detected_by,
                })
            return base

    def list(self, owner_id: str = LEGACY_OWNER_ID) -> list[dict]:
        with SessionLocal() as session:
            projects = session.query(Project).filter_by(owner_id=owner_id).all()
            project_ids = [project.id for project in projects]
            scans = session.query(Scan).filter(Scan.project_id.in_(project_ids)).order_by(Scan.started_at.desc()).all()
            return [self.get(scan.id) for scan in scans]

    def mark_interrupted_restarts(self) -> int:
        now = self.clock.now()
        with SessionLocal() as session:
            scans = session.query(Scan).filter(Scan.status.in_(["queued", "scanning", "analyzing"])).all()
            for scan in scans:
                scan.status = "failed"
                scan.progress = 100
                scan.error = "Analysis was interrupted by a restart."
                scan.finished_at = now
            session.commit()
            return len(scans)

    def cleanup_retention(self, days: int | None = None) -> int:
        retention = days if days is not None else int(os.getenv("TRACELENS_RETENTION_DAYS", "30"))
        cutoff = self.clock.now() - timedelta(days=retention)
        with SessionLocal() as session:
            scans = session.query(Scan).filter(Scan.finished_at.is_not(None), Scan.finished_at < cutoff).all()
            count = len(scans)
            for scan in scans:
                session.query(FindingRecord).filter_by(scan_id=scan.id).delete()
                session.delete(scan)
            session.commit()
            return count
