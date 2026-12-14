import json
import random
import sys


def metrics(predicted: set[str], expected: set[str]) -> dict:
    tp = len(predicted & expected)
    fp = len(predicted - expected)
    fn = len(expected - predicted)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1,
            "false_positives": sorted(predicted - expected),
            "false_negatives": sorted(expected - predicted)}


def bootstrap_ci(predicted: set[str], expected: set[str], seed: int = 20261212, samples: int = 1000) -> dict:
    rng = random.Random(seed)
    items = sorted(predicted | expected)
    if not items:
        return {"precision": [0.0, 0.0], "recall": [0.0, 0.0], "f1": [0.0, 0.0]}
    values = {"precision": [], "recall": [], "f1": []}
    for _ in range(samples):
        boot = [rng.choice(items) for _ in items]
        p = {item for item in boot if item in predicted}
        e = {item for item in boot if item in expected}
        result = metrics(p, e)
        for key in values:
            values[key].append(result[key])
    result = {}
    for key, list_value in values.items():
        list_value.sort()
        result[key] = [list_value[int(0.025 * len(list_value))], list_value[int(0.975 * len(list_value))]]
    return result


if __name__ == "__main__":
    print(json.dumps({"status": "pending-real-repository-labels", "synthetic": True}, indent=2))
