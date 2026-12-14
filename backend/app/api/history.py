from fastapi import APIRouter, Depends, HTTPException, Query

from app.auth.dependencies import require_scope
from app.db import SessionLocal
from app.models.db_models import FindingHistory, Project, Scan


router = APIRouter(prefix="/api", tags=["History"])


@router.get("/projects")
def list_projects(principal=Depends(require_scope("history"))):
    with SessionLocal() as session:
        projects = session.query(Project).filter_by(owner_id=principal["owner_id"]).all()
        return [{"id": p.id, "name": p.name, "source_kind": p.source_kind, "github_url": p.github_url} for p in projects]


@router.get("/projects/{project_id}/history")
def project_history(project_id: str, principal=Depends(require_scope("history"))):
    with SessionLocal() as session:
        project = session.query(Project).filter_by(id=project_id, owner_id=principal["owner_id"]).first()
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found.")
        scans = session.query(Scan).filter_by(project_id=project_id).order_by(Scan.sequence_number.desc()).all()
        return [{
            "scan_id": s.id,
            "sequence_number": s.sequence_number,
            "status": s.status,
            "state_counts": s.lifecycle_summary or {},
            "score_delta": s.score_delta,
        } for s in scans]


@router.get("/projects/{project_id}/diff")
def project_diff(project_id: str, from_scan: int = Query(alias="from"), to_scan: int = Query(alias="to"), principal=Depends(require_scope("history"))):
    with SessionLocal() as session:
        project = session.query(Project).filter_by(id=project_id, owner_id=principal["owner_id"]).first()
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found.")
        history = session.query(FindingHistory).filter_by(project_id=project_id).all()
        return {"from": from_scan, "to": to_scan, "findings": [
            {"fingerprint": h.fingerprint, "state": h.status, "rule_id": h.rule_id, "file": h.last_file}
            for h in history
        ]}
