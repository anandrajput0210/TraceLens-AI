from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class RawDetection:
    rule_family: str
    relative_path: str
    line: int
    secret_value: str
    detector: str
    severity: str
    confidence: float


class Detector(Protocol):
    def detect(self, absolute_path: str, relative_path: str) -> list[RawDetection]:
        ...
