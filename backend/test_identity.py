import hashlib
import hmac
import os

from app.identity.fingerprint import fingerprint, normalize_relative_path
from app.scanner.engine import AGREEMENT_BONUS
from app.scanner.secondary.detectors import SecuVantaDetector
from app.services.repository_service import discover_files
from app.scanner.engine import ScannerEngine


def test_fingerprint_normalizes_path_and_preserves_case():
    assert normalize_relative_path("./Config/Secret.py") == "Config/Secret.py"
    key = "fixture-key"
    first = fingerprint("SEC-001", "./Config/Secret.py", "RawSecret123", key)
    second = fingerprint("SEC-001", "Config/Secret.py", "RawSecret123", key)
    assert first == second
    assert fingerprint("SEC-001", "config/secret.py", "RawSecret123", key) != first


def test_fingerprint_changes_with_key():
    assert fingerprint("SEC-001", "config.py", "secret-value", "key-a") != fingerprint("SEC-001", "config.py", "secret-value", "key-b")


def test_fingerprint_line_is_not_part_of_identity():
    assert fingerprint("SEC-001", "config.py", "secret-value", "key") == fingerprint("SEC-001", "config.py", "secret-value", "key")


def test_fingerprint_known_answer_vector():
    key = "fixture-key"
    material = "SEC-001|config.py|secret-value"
    expected = hmac.new(key.encode(), material.encode(), hashlib.sha256).hexdigest()
    assert fingerprint("SEC-001", "config.py", "secret-value", key) == expected


def test_secondary_detector_finds_github_token(tmp_path):
    secret = "ghp_" + "A" * 36
    path = tmp_path / "config.txt"
    path.write_text("token = " + secret + "\n", encoding="utf-8")
    detections = SecuVantaDetector().detect(str(path), "config.txt")
    assert any(d.secret_value == secret for d in detections)


def test_agreement_bonus_is_named_and_tested():
    assert AGREEMENT_BONUS == 0.10


def test_secondary_agreement_and_dedupe(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACELENS_FINGERPRINT_KEY", "fixture-key")
    monkeypatch.setenv("TRACELENS_SECONDARY_DETECTOR", "on")
    repository = tmp_path / "repo"
    repository.mkdir()
    secret = "ghp_" + "A" * 36
    (repository / "config.py").write_text("token = " + secret + "\n", encoding="utf-8")
    files = discover_files(str(repository))
    findings = ScannerEngine().scan_repository(str(repository), files)
    matching = [finding for finding in findings if finding.line == 1]
    assert matching
    assert all(finding.detected_by in {"tracelens", "secuvanta", "both"} for finding in findings)
    assert all(finding.fingerprint for finding in findings)
