from __future__ import annotations

from datetime import datetime
from typing import Iterable


def analyze_lifecycle(
    previous: dict[str, dict],
    current_fingerprints: Iterable[str],
    now: datetime,
) -> tuple[dict[str, dict], dict[str, int]]:
    if previous is None:
        previous = {}
    before = dict(previous)
    current = set(current_fingerprints)
    states: dict[str, dict] = {}
    counts = {"NEW": 0, "PERSISTENT": 0, "REGRESSED": 0, "FIXED": 0, "UNKNOWN": 0}

    for fp in sorted(current):
        old = before.get(fp)
        if old is None:
            state = "NEW"
            first_seen_scan_id = None
            times_seen = 1
            fixed_at = None
            regressed_count = 0
        elif old.get("status") == "FIXED":
            state = "REGRESSED"
            first_seen_scan_id = old.get("first_seen_scan_id")
            times_seen = int(old.get("times_seen", 0)) + 1
            fixed_at = old.get("fixed_at")
            regressed_count = int(old.get("regressed_count", 0)) + 1
        else:
            state = "PERSISTENT"
            first_seen_scan_id = old.get("first_seen_scan_id")
            times_seen = int(old.get("times_seen", 0)) + 1
            fixed_at = old.get("fixed_at")
            regressed_count = int(old.get("regressed_count", 0))
        states[fp] = {
            "status": state,
            "first_seen_scan_id": first_seen_scan_id,
            "times_seen": times_seen,
            "fixed_at": fixed_at,
            "regressed_count": regressed_count,
        }
        counts[state] += 1

    for fp, old in before.items():
        if fp not in current and old.get("status") == "FIXED":
            states[fp] = {
                "status": "FIXED",
                "first_seen_scan_id": old.get("first_seen_scan_id"),
                "times_seen": int(old.get("times_seen", 0)),
                "fixed_at": old.get("fixed_at"),
                "regressed_count": int(old.get("regressed_count", 0)),
            }
        elif fp not in current and old.get("status") not in {"FIXED", "UNKNOWN"}:
            states[fp] = {
                "status": "FIXED",
                "first_seen_scan_id": old.get("first_seen_scan_id"),
                "times_seen": int(old.get("times_seen", 0)),
                "fixed_at": now,
                "regressed_count": int(old.get("regressed_count", 0)),
            }
            counts["FIXED"] += 1
    return states, counts
