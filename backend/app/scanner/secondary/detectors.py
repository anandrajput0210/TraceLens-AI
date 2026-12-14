import re
from pathlib import Path

from app.scanner.detector_api import RawDetection
from app.scanner.secondary.entropy import is_high_entropy, calculate_entropy


DETECTION_RULES = [
    ("AWS Access Key", r"\bAKIA[0-9A-Z]{16}\b", "CRITICAL"),
    ("GitHub Personal Access Token", r"\bgh[pousr]_[A-Za-z0-9_]{20,255}\b", "CRITICAL"),
    ("JWT Token", r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "HIGH"),
    ("Database Connection String", r"\b(?:postgres|postgresql|mysql|mongodb)://[^\s\"']+", "HIGH"),
]

CREDENTIAL_ASSIGNMENT_PATTERN = re.compile(
    r"""\b([A-Za-z_][A-Za-z0-9_]*)\s*[=:]\s*["']([A-Za-z0-9_\-+/=]{20,})["']""",
    re.IGNORECASE,
)
PASSWORD_PATTERN = re.compile(r"""(?ix)\b(?:password|passwd|pwd|secret)\b\s*[:=]\s*["']?([^\s"']{6,})""")


class SecuVantaDetector:
    def detect(self, absolute_path: str, relative_path: str) -> list[RawDetection]:
        try:
            text = Path(absolute_path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        detections = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            for family, pattern, severity in DETECTION_RULES:
                for match in re.finditer(pattern, line):
                    detections.append(RawDetection(family, relative_path, line_number, match.group(), "secuvanta", severity, 0.90))
            assignment = CREDENTIAL_ASSIGNMENT_PATTERN.search(line)
            if assignment and is_high_entropy(assignment.group(2)):
                detections.append(RawDetection("High-Entropy Secret", relative_path, line_number, assignment.group(2), "secuvanta", "MEDIUM", 0.80))
            password = PASSWORD_PATTERN.search(line)
            if password:
                detections.append(RawDetection("Hardcoded Password", relative_path, line_number, password.group(1), "secuvanta", "HIGH", 0.85))
        return detections
