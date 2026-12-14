from datetime import datetime, timezone

from app.history.lifecycle import analyze_lifecycle


FIXED_INSTANT = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_lifecycle_new_persistent_regressed_fixed_and_idempotent():
    states, summary = analyze_lifecycle({}, ["fp-a"], FIXED_INSTANT)
    assert states["fp-a"]["status"] == "NEW"
    assert summary["NEW"] == 1

    states, summary = analyze_lifecycle(states, ["fp-a"], FIXED_INSTANT)
    assert states["fp-a"]["status"] == "PERSISTENT"

    states_fixed, summary_fixed = analyze_lifecycle(states, [], FIXED_INSTANT)
    assert states_fixed["fp-a"]["status"] == "FIXED"

    states, summary = analyze_lifecycle(states_fixed, ["fp-a"], FIXED_INSTANT)
    assert states["fp-a"]["status"] == "REGRESSED"

    recomputed, _ = analyze_lifecycle(states_fixed, [], FIXED_INSTANT)
    assert recomputed["fp-a"]["status"] == "FIXED"


def test_dedupe_and_rename_show_fixed_and_new():
    states, _ = analyze_lifecycle({}, ["fp-old", "fp-old"], FIXED_INSTANT)
    states_fixed, summary = analyze_lifecycle(states, ["fp-new"], FIXED_INSTANT)
    assert "fp-old" in states_fixed
    assert states_fixed["fp-old"]["status"] == "FIXED"
    assert states_fixed["fp-new"]["status"] == "NEW"
