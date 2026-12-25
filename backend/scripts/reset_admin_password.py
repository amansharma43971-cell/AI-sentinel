"""Interactive CLI script to reset the first admin user's password safely.

Uses getpass so passwords are never echoed, printed, logged, or stored in plaintext.
Reuses the exact Argon2id hashing and strength validation used by the backend API.

Usage:
    cd backend && .venv/bin/python scripts/reset_admin_password.py
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.security import hash_password, validate_password_strength
from app.database.session import SessionLocal
from app.models.models import User


def main() -> int:
    db = SessionLocal()
    try:
        admin = (
            db.query(User)
            .filter(User.role == "admin")
            .order_by(User.id.asc())
            .first()
        )
        if not admin:
            print("No user with role 'admin' found in the database.", file=sys.stderr)
            return 1

        new_password = getpass.getpass("New password: ")
        confirm_password = getpass.getpass("Confirm new password: ")

        if not new_password:
            print("Password cannot be empty.", file=sys.stderr)
            return 1
        if new_password != confirm_password:
            print("Passwords do not match. No changes made.", file=sys.stderr)
            return 1

        pw_err = validate_password_strength(new_password)
        if pw_err:
            print(f"{pw_err} No changes made.", file=sys.stderr)
            return 1

        admin.password_hash = hash_password(new_password)
        admin.failed_login_attempts = 0
        admin.locked_until = None
        db.commit()
        print(f"Updated password for admin user: {admin.username}")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
