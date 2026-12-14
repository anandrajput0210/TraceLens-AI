from dataclasses import dataclass
from threading import Lock
from time import monotonic


@dataclass
class TokenBucket:
    capacity: float
    refill_per_second: float
    tokens: float
    updated_at: float


class InMemoryTokenBucketLimiter:
    def __init__(self, capacity: float, refill_per_second: float, clock=None):
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.clock = clock or monotonic
        self.buckets: dict[str, TokenBucket] = {}
        self.lock = Lock()

    def consume(self, key: str) -> tuple[bool, int]:
        now = float(self.clock())
        with self.lock:
            bucket = self.buckets.get(key)
            if bucket is None:
                bucket = TokenBucket(self.capacity, self.refill_per_second, self.capacity, now)
                self.buckets[key] = bucket
            elapsed = max(0.0, now - bucket.updated_at)
            bucket.tokens = min(self.capacity, bucket.tokens + elapsed * self.refill_per_second)
            bucket.updated_at = now
            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return True, 0
            retry = max(1, int((1.0 - bucket.tokens) / self.refill_per_second + 0.999))
            return False, retry
