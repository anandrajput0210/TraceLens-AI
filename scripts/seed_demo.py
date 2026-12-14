import shutil
import tempfile
from pathlib import Path

from app.auth.dependencies import create_api_key, create_owner


def main():
    owner_id = create_owner("TraceLens demo")
    key = create_api_key(owner_id, ["analyze", "ai", "history", "fix"], "demo")
    print(owner_id)
    print(key)

    demo = Path("demo-repo").resolve()
    first = Path(tempfile.mkdtemp(prefix="tracelens-demo-first-"))
    shutil.copytree(demo, first / "repo", dirs_exist_ok=True)
    print(first / "repo")


if __name__ == "__main__":
    main()
