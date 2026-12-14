import hashlib
import json
import random
import tempfile
from pathlib import Path


def generate(seed: int = 20261212, count: int = 400) -> dict:
    rng = random.Random(seed)
    root = Path(tempfile.mkdtemp(prefix="tracelens-synthetic-"))
    manifest = []
    kinds = ["github", "aws", "jwt", "password", "placeholder", "hash", "uuid", "base64", "random"]
    files = ["config/prod.py", "tests/test_config.py", "docs/example.env", ".env.example", ".github/workflows/ci.yml"]
    for index in range(count):
        kind = kinds[index % len(kinds)]
        relative = files[index % len(files)]
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if kind == "github":
            value = "ghp_" + "".join(rng.choice("ABCDEF0123456789") for _ in range(36))
            line_text = f'TOKEN = "{value}"'
            should_flag = True
        elif kind == "aws":
            value = "AKIA" + "".join(rng.choice("ABCDEF0123456789") for _ in range(16))
            line_text = f'AWS_KEY = "{value}"'
            should_flag = True
        elif kind == "jwt":
            value = "eyJ" + "A" * 20 + "." + "B" * 20 + "." + "C" * 20
            line_text = f'TOKEN = "{value}"'
            should_flag = True
        elif kind == "password":
            value = "".join(rng.choice("abcdefghijkLMNOPQRSTUVWXYZ0123456789") for _ in range(20))
            line_text = f'password = "{value}"'
            should_flag = True
        elif kind == "placeholder":
            line_text = 'password = "changeme"'
            should_flag = False
        elif kind == "hash":
            line_text = 'value = "' + "a" * 64 + '"'
            should_flag = False
        elif kind == "uuid":
            line_text = 'value = "12345678-1234-4abc-8def-1234567890ab"'
            should_flag = False
        elif kind == "base64":
            line_text = 'value = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="'
            should_flag = False
        else:
            line_text = 'value = "' + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24)) + '"'
            should_flag = False
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line_text + "\n")
        line = sum(1 for _ in path.open("r", encoding="utf-8"))
        manifest.append({"file": relative, "line": line, "kind": kind, "is_secret": should_flag, "should_flag": should_flag})
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
    (root / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2), encoding="utf-8")
    return {"path": str(root), "n": count, "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(generate(), indent=2))
