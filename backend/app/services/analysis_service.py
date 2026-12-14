import shutil
from pathlib import Path

from app.risk.scoring import get_risk_level, scoring_policy
from app.scanner.engine import ScannerEngine
from app.services.repository_service import discover_files
from app.utils.redaction import redact_evidence
from app.services.analysis_store import AnalysisStore


STORE = AnalysisStore()


def serialize_finding(finding):
    payload = {
        "id": finding.id,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "category": finding.category,
        "file": finding.file.replace("\\", "/"),
        "line": finding.line,

        # Never expose raw credentials through the API.
        "evidence": redact_evidence(
            finding.evidence
        ),

        "base_severity": finding.base_severity,
        "confidence": finding.confidence,

        "environment": finding.environment,
        "environment_confidence": finding.environment_confidence,

        "exposure": finding.exposure,
        "exposure_confidence": finding.exposure_confidence,

        "reachability": finding.reachability,

        "context_score": finding.context_score,
        "risk_level": finding.risk_level,

        "risk_path": [
            node.replace("\\", "/")
            for node in finding.risk_path
        ],
    }
    payload["fingerprint"] = getattr(finding, "fingerprint", None)
    payload["detected_by"] = getattr(finding, "detected_by", "tracelens")
    return payload


def run_analysis(
    analysis_id: str,
    repository_path: str,
    repository_name: str,
):
    """
    Run TraceLens against a repository.

    Repository source code is analyzed as data.
    It is never executed.
    """

    try:
        STORE.update_status(analysis_id, "scanning", 25)

        # -----------------------------------------------------
        # Discover repository files
        # -----------------------------------------------------

        files = discover_files(
            repository_path
        )

        STORE.update_status(analysis_id, "analyzing", 50)

        # -----------------------------------------------------
        # Run TraceLens scanner
        # -----------------------------------------------------

        engine = ScannerEngine()

        findings = engine.scan_repository(
            repository_path,
            files,
        )

        # ScannerEngine isolates individual scanner failures
        # and stores them in engine.errors.
        scanner_errors = engine.errors

        # If scanner components failed but the overall analysis
        # still produced results, mark the analysis as partial.
        analysis_status = (
            "partial"
            if scanner_errors
            else "completed"
        )

        # -----------------------------------------------------
        # Put highest-context risks first.
        # -----------------------------------------------------

        findings = sorted(
            findings,
            key=lambda finding: finding.context_score,
            reverse=True,
        )

        # -----------------------------------------------------
        # Overall application risk
        # -----------------------------------------------------

        overall_score = max(
            (
                finding.context_score
                for finding in findings
            ),
            default=0,
        )

        overall_level = get_risk_level(overall_score)

        # -----------------------------------------------------
        # Store analysis result
        # -----------------------------------------------------

        STORE.complete(
            analysis_id,
            repository_name,
            len(files),
            len(findings),
            overall_score,
            overall_level,
            scoring_policy(),
            scanner_errors,
            [serialize_finding(finding) for finding in findings],
            analysis_status,
        )

    except Exception as error:

        STORE.update_status(
            analysis_id,
            "failed",
            100,
            redact_evidence(str(error)),
        )

    finally:

        # -----------------------------------------------------
        # Remove temporary repository after analysis.
        # -----------------------------------------------------

        try:
            shutil.rmtree(
                repository_path,
                ignore_errors=True,
            )

        except Exception:
            pass


def create_analysis(
    repository_path: str,
    project_name: str | None = None,
    github_url: str | None = None,
    source_kind: str = "zip",
):
    return STORE.create(repository_path, project_name=project_name, github_url=github_url, source_kind=source_kind)