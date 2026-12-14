import logging
import shutil
import tempfile
import os
import uuid
from datetime import timedelta
from pathlib import Path
from zipfile import BadZipFile
from zipfile import ZipFile
from fastapi.responses import FileResponse

from fastapi import (
    APIRouter,
    BackgroundTasks,
    File,
    Form,
    HTTPException,
    UploadFile,
    Depends,
)
from app.auth.dependencies import require_scope
from app.core.clock import SystemClock
from app.db import SessionLocal
from app.models.db_models import Workspace
from app.containment.service import contain

from app.services.archive_service import safe_extract_zip
from app.services.analysis_service import (
    create_analysis,
    run_analysis,
)
from app.services.analysis_store import AnalysisStore
from app.services.github_service import download_github_repository


logger = logging.getLogger(__name__)

MAX_UPLOAD_SIZE = 50_000_000  # 50 MB
UPLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MB

router = APIRouter(
    prefix="/api/analyze",
    tags=["Analysis"],
)

def _run_analysis_and_cleanup(
    analysis_id: str,
    repository_path: str,
    repository_name: str,
    temp_root: str,
) -> None:
    """Run the analysis and remove its entire temporary workspace."""
    try:
        run_analysis(
            analysis_id,
            repository_path,
            repository_name,
        )
    finally:
        shutil.rmtree(
            temp_root,
            ignore_errors=True,
        )

@router.post("")
async def start_analysis(
    background_tasks: BackgroundTasks,
    repository: UploadFile | None = File(None),
    github_url: str | None = Form(None),
    project_name: str | None = Form(None),
    retain_for_fix: bool = Form(False),
    principal=Depends(require_scope("analyze")),
):
    """
    Analyze a repository from either:

    1. Uploaded ZIP file
    2. Public GitHub repository URL

    Repository source code is treated as data.
    It is never executed.
    """

    # ---------------------------------------------------------
    # Validate repository source
    # ---------------------------------------------------------

    has_zip = repository is not None
    has_github = bool(github_url and github_url.strip())

    if not has_zip and not has_github:
        raise HTTPException(
            status_code=400,
            detail="Provide either a repository ZIP or a GitHub repository URL.",
        )

    if has_zip and has_github:
        raise HTTPException(
            status_code=400,
            detail="Provide either a repository ZIP or a GitHub repository URL, not both.",
        )

    # ---------------------------------------------------------
    # Create temporary workspace
    # ---------------------------------------------------------

    temp_root = Path(
        tempfile.mkdtemp(
            prefix="tracelens_"
        )
    )

    zip_path = temp_root / "repository.zip"

    try:

        # =====================================================
        # SOURCE 1: Uploaded ZIP
        # =====================================================

        if has_zip:

            filename = repository.filename or ""

            if not filename.lower().endswith(".zip"):
                raise HTTPException(
                    status_code=400,
                    detail="Only ZIP repositories are supported.",
                )

            total_uploaded = 0

            with zip_path.open("wb") as output:
                while True:
                    chunk = await repository.read(UPLOAD_CHUNK_SIZE)

                    if not chunk:
                        break

                    total_uploaded += len(chunk)

                    if total_uploaded > MAX_UPLOAD_SIZE:
                        raise HTTPException(
                            status_code=413,
                            detail=(
                                "Uploaded ZIP exceeds the maximum "
                                "allowed upload size."
                            ),
                        )
                    output.write(chunk)

        # =====================================================
        # SOURCE 2: GitHub repository
        # =====================================================

        else:

            download_github_repository(
                github_url.strip(),
                str(zip_path),
            )

        # -----------------------------------------------------
        # Extract repository safely
        # -----------------------------------------------------

        extraction_dir = temp_root / "repository"

        extraction_dir.mkdir()

        repository_path = safe_extract_zip(
            str(zip_path),
            str(extraction_dir),
        )

        # -----------------------------------------------------
        # Create analysis
        # -----------------------------------------------------

        analysis_id = create_analysis(
            repository_path,
            project_name=project_name,
            github_url=github_url,
            source_kind="github" if has_github else "zip",
        )

        if retain_for_fix:
            owner_id = principal["owner_id"]
            base_root = Path(os.getenv("TRACELENS_WORKSPACE_ROOT", tempfile.gettempdir()) or tempfile.gettempdir())
            workspace_root = base_root / owner_id / analysis_id
            tree = workspace_root / "tree"
            tree.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(repository_path, tree)
            tree.chmod(0o700)
            now = SystemClock().now()
            ttl = int(os.getenv("TRACELENS_WORKSPACE_TTL_MINUTES", "60"))
            with SessionLocal() as session:
                session.add(Workspace(
                    id=str(uuid.uuid4()),
                    scan_id=analysis_id,
                    owner_id=owner_id,
                    relative_root=str(tree),
                    created_at=now,
                    expires_at=now + timedelta(minutes=ttl),
                ))
                session.commit()

        # -----------------------------------------------------
        # Run existing TraceLens pipeline
        # -----------------------------------------------------

        background_tasks.add_task(
            _run_analysis_and_cleanup,
            analysis_id,
            repository_path,
            Path(repository_path).name,
            str(temp_root),
        )
        return {
            "analysis_id": analysis_id,
            "status": "queued",
            "message": "Repository analysis started.",
        }

    except HTTPException:
        shutil.rmtree(
            temp_root,
            ignore_errors=True,
        )
        raise
    except BadZipFile as error:
        shutil.rmtree(
            temp_root,
            ignore_errors=True,
        )

        raise HTTPException(
            status_code=400,
            detail="The supplied archive is not a valid ZIP file.",
        ) from error
    except ValueError as error:

        shutil.rmtree(
            temp_root,
            ignore_errors=True,
        )

        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    except Exception as error:
        logger.exception("Unexpected repository ingestion failure")

        shutil.rmtree(
            temp_root,
            ignore_errors=True,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to process the repository. "
                "Check the ZIP file or GitHub URL and try again."
            ),
        ) from error

@router.get("/{analysis_id}")
def get_analysis(analysis_id: str, principal=Depends(require_scope("history"))):
    analysis = AnalysisStore().get(analysis_id)

    if analysis is None:

        raise HTTPException(
            status_code=404,
            detail="Analysis not found.",
        )

    return analysis


@router.get("/{analysis_id}/workspace.zip")
def download_workspace(analysis_id: str, principal=Depends(require_scope("fix"))):
    with SessionLocal() as session:
        workspace = session.query(Workspace).filter_by(scan_id=analysis_id, owner_id=principal["owner_id"]).first()
        if workspace is None:
            raise HTTPException(status_code=404, detail="Retained workspace not found.")
        if SystemClock().now() >= workspace.expires_at:
            shutil.rmtree(Path(workspace.relative_root).parent, ignore_errors=True)
            session.delete(workspace)
            session.commit()
            raise HTTPException(status_code=404, detail="Retained workspace expired.")
        tree = Path(workspace.relative_root)
    if not tree.is_dir():
        raise HTTPException(status_code=404, detail="Retained workspace not found.")
    output = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
    output.close()
    with ZipFile(output.name, "w") as archive:
        for path in tree.rglob("*"):
            if path.is_file() and "backups" not in path.relative_to(tree).parts:
                archive.write(path, path.relative_to(tree))
    return FileResponse(output.name, media_type="application/zip", filename=f"{analysis_id}-fixed.zip")


@router.post("/{analysis_id}/findings/{fingerprint}/contain")
def contain_finding(analysis_id: str, fingerprint: str, principal=Depends(require_scope("fix"))):
    return contain(principal["owner_id"], analysis_id, fingerprint)

