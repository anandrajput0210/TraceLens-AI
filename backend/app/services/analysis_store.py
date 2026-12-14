from __future__ import annotations

import os
import secrets
import uuid
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.core.clock import Clock, SystemClock
from app.db import SessionLocal
from app.models.db_models import Containment, FindingRecord, FindingHistory, Owner, Project, Scan, Workspace
from app.history.lifecycle import analyze_lifecycle


LEGACY_OWNER_ID = "00000000-0000-0000-0000-000000000001"


def normalize_github_url(url: str | None) -> str | None:
    if not url:
        return None
    normalized = url.strip().rstrip("/")
    if normalized.startswith("git@github.com:"):
        normalized = "https://github.com/" + normalized.split(":", 1)[1]
    if normalized.startswith("http://"):
        normalized = "https://" + normalized[len("http://"):]
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    return normalized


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

    def create(self, repository_path: str, owner_id: str = LEGACY_OWNER_ID, source_kind: str = "zip", project_name: str | None = None, github_url: str | None = None) -> str:
        repository_name = (project_name or Path(repository_path).name).strip()
        github_url = normalize_github_url(github_url)
        now = self.clock.now()
        with SessionLocal() as session:
            self._owner(session, owner_id)
            project = session.query(Project).filter_by(owner_id=owner_id, name=repository_name).first()
            if project is None and github_url:
                project = session.query(Project).filter_by(owner_id=owner_id, github_url=github_url).first()
            if project is None:
                project = Project(
                    id=str(uuid.uuid4()),
                    owner_id=owner_id,
                    name=repository_name,
                    source_kind=source_kind,
                    github_url=github_url,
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
            previous = session.query(Scan).filter(
                Scan.project_id == scan.project_id,
                Scan.id != scan_id,
                Scan.status.in_(["completed", "partial"]),
            ).order_by(Scan.sequence_number.desc()).first()
            previous_score = previous.overall_score if previous and previous.overall_score is not None else 0.0
            scan.score_delta = (overall_score - previous_score) if previous else 0.0
            can_resolve = status not in {"failed", "partial"} and not scanner_errors
            if can_resolve:
                histories = session.query(FindingHistory).filter_by(project_id=scan.project_id).all()
                before = {
                    h.fingerprint: {
                        "status": h.status,
                        "first_seen_scan_id": h.first_seen_scan_id,
                        "times_seen": h.times_seen,
                        "fixed_at": h.fixed_at,
                        "regressed_count": h.regressed_count,
                    }
                    for h in histories
                }
                current = {p.get("fingerprint") for p in finding_payloads if p.get("fingerprint")}
                states, summary = analyze_lifecycle(before, current, now)
                scan.lifecycle_summary = summary
                for fp, state in states.items():
                    history = session.query(FindingHistory).filter_by(project_id=scan.project_id, fingerprint=fp).first()
                    payload = next((p for p in finding_payloads if p.get("fingerprint") == fp), {})
                    if history is None:
                        history = FindingHistory(
                            id=str(uuid.uuid4()),
                            project_id=scan.project_id,
                            fingerprint=fp,
                            status=state["status"],
                            first_seen_scan_id=scan_id if state["status"] != "FIXED" else state["first_seen_scan_id"],
                            last_seen_scan_id=scan_id if state["status"] != "FIXED" else history.last_seen_scan_id if history else None,
                            times_seen=state["times_seen"],
                            fixed_at=state["fixed_at"],
                            regressed_count=state["regressed_count"],
                            rule_id=payload.get("rule_id", ""),
                            last_file=payload.get("file", ""),
                        )
                        session.add(history)
                    else:
                        history.status = state["status"]
                        history.times_seen = state["times_seen"]
                        history.fixed_at = state["fixed_at"]
                        history.regressed_count = state["regressed_count"]
                        if state["status"] != "FIXED":
                            history.last_seen_scan_id = scan_id
                            history.last_file = payload.get("file", history.last_file)
                            history.rule_id = payload.get("rule_id", history.rule_id)
                        if history.first_seen_scan_id is None:
                            history.first_seen_scan_id = scan_id
            else:
                scan.lifecycle_summary = {"NEW": 0, "PERSISTENT": 0, "REGRESSED": 0, "FIXED": 0, "UNKNOWN": len({p.get("fingerprint") for p in finding_payloads if p.get("fingerprint")})}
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
                history = session.query(FindingHistory).filter_by(project_id=scan.project_id, fingerprint=record.fingerprint).first()
                workspace = session.query(Workspace).filter_by(scan_id=scan.id, owner_id=project.owner_id).first()
                containment = session.query(Containment).filter_by(scan_id=scan.id, fingerprint=record.fingerprint).order_by(Containment.created_at.desc()).first()
                fixable = bool(workspace and record.fingerprint and record.rule_id in {"SEC-001", "SEC-002"})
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
                    "lifecycle": history.status if history else "NEW",
                    "fixable": fixable,
                    "containment": {"status": containment.status, "containment_id": containment.id} if containment else None,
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
