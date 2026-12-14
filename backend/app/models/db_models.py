from __future__ import annotations

from datetime import datetime
from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


json_type = JSON().with_variant(JSONB(), "postgresql")


class Owner(Base):
    __tablename__ = "owners"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (UniqueConstraint("owner_id", "name", name="uq_projects_owner_name"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("owners.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    source_kind: Mapped[str] = mapped_column(String(16))
    github_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    sequence_number: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32))
    progress: Mapped[int] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    files_analyzed: Mapped[int | None] = mapped_column(Integer, nullable=True)
    findings_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    overall_score: Mapped[float | None] = mapped_column(nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    scoring_policy: Mapped[dict | None] = mapped_column(json_type, nullable=True)
    scanner_errors: Mapped[list | None] = mapped_column(json_type, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    tracelens_version: Mapped[str] = mapped_column(String(64))
    lifecycle_summary: Mapped[dict | None] = mapped_column(json_type, nullable=True)
    score_delta: Mapped[float | None] = mapped_column(nullable=True)


class FindingRecord(Base):
    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), index=True)
    finding_key: Mapped[str] = mapped_column(String(32))
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(255))
    category: Mapped[str] = mapped_column(String(64))
    file: Mapped[str] = mapped_column(String(2048))
    line: Mapped[int] = mapped_column(Integer)
    evidence: Mapped[str] = mapped_column(Text)
    base_severity: Mapped[str] = mapped_column(String(32))
    confidence: Mapped[float] = mapped_column()
    environment: Mapped[str] = mapped_column(String(32))
    environment_confidence: Mapped[float] = mapped_column()
    exposure: Mapped[str] = mapped_column(String(32))
    exposure_confidence: Mapped[float] = mapped_column()
    reachability: Mapped[str] = mapped_column(String(32))
    context_score: Mapped[float] = mapped_column()
    risk_level: Mapped[str] = mapped_column(String(32))
    risk_path: Mapped[list] = mapped_column(json_type)
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detected_by: Mapped[str] = mapped_column(String(32), default="tracelens")


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("owners.id"), index=True)
    prefix: Mapped[str] = mapped_column(String(16), index=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scopes: Mapped[list] = mapped_column(json_type)
    label: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FindingHistory(Base):
    __tablename__ = "finding_history"
    __table_args__ = (UniqueConstraint("project_id", "fingerprint", name="uq_history_project_fingerprint"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))
    first_seen_scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans.id"), nullable=True)
    last_seen_scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans.id"), nullable=True)
    times_seen: Mapped[int] = mapped_column(Integer)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    regressed_count: Mapped[int] = mapped_column(Integer)
    rule_id: Mapped[str] = mapped_column(String(64))
    last_file: Mapped[str] = mapped_column(String(2048))


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), unique=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("owners.id"), index=True)
    relative_root: Mapped[str] = mapped_column(String(2048))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Containment(Base):
    __tablename__ = "containments"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("owners.id"), index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    relative_path: Mapped[str] = mapped_column(String(2048))
    action: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32))
    original_sha256: Mapped[str] = mapped_column(String(64))
    new_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    backup_relative_path: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    original_mode: Mapped[int | None] = mapped_column(Integer, nullable=True)
