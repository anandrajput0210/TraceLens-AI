import json
import subprocess
from pathlib import Path

from benchmarks.evaluate import metrics
from benchmarks.synthetic.generate import generate


def test_metrics_handmade_fixture():
    result = metrics({"a", "b", "c"}, {"b", "c", "d"})
    assert result["precision"] == 2 / 3
    assert result["recall"] == 2 / 3
    assert round(result["f1"], 3) == 0.667
    assert result["false_positives"] == ["a"]
    assert result["false_negatives"] == ["d"]


def test_synthetic_generator_deterministic():
    first = generate(seed=123, count=40)
    second = generate(seed=123, count=40)
    first_manifest = Path(first["path"]) / "manifest.json"
    second_manifest = Path(second["path"]) / "manifest.json"
    assert first_manifest.read_bytes() == second_manifest.read_bytes()
    assert first["manifest_sha256"] == second["manifest_sha256"]
    assert first["n"] == 40


def test_generated_corpus_is_not_tracked():
    tracked = subprocess.run(["git", "ls-files"], check=True, capture_output=True, text=True).stdout
    assert "benchmarks/synthetic/corpus" not in tracked
