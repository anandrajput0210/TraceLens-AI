import argparse

from app.auth.dependencies import create_api_key, create_owner
from app.core.clock import SystemClock
from app.db import SessionLocal
from app.models.db_models import ApiKey, Owner


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("create-owner").add_argument("name")
    create_key = sub.add_parser("create-key")
    create_key.add_argument("owner_id")
    create_key.add_argument("label")
    create_key.add_argument("--scope", action="append", choices=["analyze", "ai", "history", "fix"], default=[])
    revoke = sub.add_parser("revoke-key")
    revoke.add_argument("key_prefix")
    sub.add_parser("list-keys")
    args = parser.parse_args()

    if args.command == "create-owner":
        print(create_owner(args.name))
    elif args.command == "create-key":
        scopes = args.scope or ["analyze"]
        print(create_api_key(args.owner_id, scopes, args.label))
    elif args.command == "revoke-key":
        with SessionLocal() as session:
            record = session.query(ApiKey).filter_by(prefix=args.key_prefix).first()
            if record is None:
                raise SystemExit("API key not found.")
            record.revoked_at = SystemClock().now()
            session.commit()
        print("revoked")
    elif args.command == "list-keys":
        with SessionLocal() as session:
            for record in session.query(ApiKey).order_by(ApiKey.created_at.desc()).all():
                owner = session.get(Owner, record.owner_id)
                print(record.prefix, owner.name if owner else record.owner_id, ",".join(record.scopes), "revoked" if record.revoked_at else "active")


if __name__ == "__main__":
    main()
