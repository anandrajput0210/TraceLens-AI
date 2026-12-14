import sys
from app.db import upgrade_database


if len(sys.argv) == 2 and sys.argv[1] == "upgrade":
    upgrade_database()
else:
    raise SystemExit("Usage: python -m app.db upgrade")
