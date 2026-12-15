"""Populate USERS_DB_PATH with salted SHA-256 demo user accounts.

Usage (from project root):
    python scripts/populate_users.py
    python scripts/populate_users.py --add charlie secret123
    python scripts/populate_users.py --reset
"""

import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.access.auth.user_store import UserStore
from src.constants import USERS_DB_PATH

DEFAULT_USERS = [
    ("alice", "alice123"),
    ("bob", "bob12345"),
    ("admin", "admin123"),
]


def _ensure_valid_json(db_path: Path) -> None:
    if db_path.exists() and db_path.read_text(encoding="utf-8").strip() == "":
        db_path.write_text("{}", encoding="utf-8")


def populate_users(
    reset: bool = False,
    extra_user: tuple[str, str] | None = None,
) -> None:
    USERS_DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    if reset and USERS_DB_PATH.exists():
        USERS_DB_PATH.write_text("{}", encoding="utf-8")
        print(f"[RESET] Cleared {USERS_DB_PATH}")

    _ensure_valid_json(USERS_DB_PATH)
    store = UserStore(db_path=USERS_DB_PATH)

    users_to_add = [extra_user] if extra_user else DEFAULT_USERS

    for username, password in users_to_add:
        if store.user_exists(username):
            print(f"[SKIP] User '{username}' already exists.")
        else:
            store.register_user(username, password)
            print(f"[OK]   Registered user '{username}'")


def main() -> None:
    parser = argparse.ArgumentParser(description="Populate demo users in USERS_DB_PATH.")
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Clear existing users DB before seeding.",
    )
    parser.add_argument(
        "--add",
        nargs=2,
        metavar=("USERNAME", "PASSWORD"),
        help="Register a single custom user instead of the default list.",
    )
    args = parser.parse_args()

    extra = tuple(args.add) if args.add else None
    populate_users(reset=args.reset, extra_user=extra)


if __name__ == "__main__":
    main()