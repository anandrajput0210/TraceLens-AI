from fastapi import APIRouter, Depends

from app.auth.dependencies import require_scope
from app.containment.service import rollback


router = APIRouter(prefix="/api/containments", tags=["Containment"])


@router.post("/{containment_id}/rollback")
def rollback_containment(containment_id: str, principal=Depends(require_scope("fix"))):
    return rollback(principal["owner_id"], containment_id)
