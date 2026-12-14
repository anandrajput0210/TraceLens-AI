import math
from collections import Counter


def calculate_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 2)


def is_high_entropy(value: str, threshold: float = 4.0) -> bool:
    return len(value) >= 20 and calculate_entropy(value) >= threshold
