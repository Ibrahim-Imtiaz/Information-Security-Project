import argparse
import getpass
import os
import sys

import app.models  # noqa: F401
from app.core.database import SessionLocal, engine, ensure_schema_upgraded
from app.core.exceptions import ConflictError
from app.models.enums import UserRole
from app.schemas.auth import UserCreate
from app.services.auth_service import AuthService
from app.services.playbook_service import seed_default_playbooks


def init_db() -> None:
    ensure_schema_upgraded(engine)
    db = SessionLocal()
    try:
        seed_default_playbooks(db)
    finally:
        db.close()
    print("Database initialized successfully.")


def create_admin(
    username: str | None = None,
    email: str | None = None,
    password: str | None = None,
    skip_if_exists: bool = False,
) -> int:
    ensure_schema_upgraded(engine)

    resolved_username = username or os.environ.get("INCIDENTFLOW_ADMIN_USERNAME", "").strip()
    resolved_email = email or os.environ.get("INCIDENTFLOW_ADMIN_EMAIL", "").strip()
    resolved_password = password or os.environ.get("INCIDENTFLOW_ADMIN_PASSWORD", "")

    if not resolved_username:
        resolved_username = input("Admin username: ").strip()
    if not resolved_email:
        resolved_email = input("Admin email: ").strip()
    if not resolved_password:
        resolved_password = getpass.getpass("Admin password (min 12 chars, 3 char classes): ")
        confirm = getpass.getpass("Confirm admin password: ")
        if resolved_password != confirm:
            print("Error: Passwords do not match.", file=sys.stderr)
            return 1

    try:
        payload = UserCreate(
            username=resolved_username,
            email=resolved_email,
            password=resolved_password,
            role=UserRole.ADMIN,
        )
    except Exception as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 1

    db = SessionLocal()
    try:
        service = AuthService(db)
        user = service.create_user(payload, actor=None)
        print(f"Administrator account created: username={user.username}, role={user.role.value}")
        return 0
    except ConflictError as exc:
        if skip_if_exists:
            print(f"Notice: {exc.message} Skipping creation.")
            return 0
        print(f"Conflict: {exc.message}", file=sys.stderr)
        return 1
    finally:
        db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="IncidentFlow administrative CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init-db", help="Initialize the SQLite database schema")

    admin_parser = subparsers.add_parser("create-admin", help="Create an initial administrator user")
    admin_parser.add_argument("--username", help="Admin username (or set INCIDENTFLOW_ADMIN_USERNAME)")
    admin_parser.add_argument("--email", help="Admin email (or set INCIDENTFLOW_ADMIN_EMAIL)")
    admin_parser.add_argument(
        "--skip-if-exists",
        action="store_true",
        help="Exit cleanly if username/email already exists",
    )

    args = parser.parse_args()
    if args.command == "init-db":
        init_db()
        return 0
    if args.command == "create-admin":
        return create_admin(
            username=args.username,
            email=args.email,
            skip_if_exists=args.skip_if_exists,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
