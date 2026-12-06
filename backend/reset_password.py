#!/usr/bin/env python3
"""
Password reset utility for Vectis.
Run inside the backend container:
  docker exec -it apisec_backend python reset_password.py

Or with a specific email and password:
  docker exec -it apisec_backend python reset_password.py admin@apisec.io NewPassword123!
"""
import sys
import os

# Make sure we can import the app
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.database import SessionLocal
from app.models import User
from app.security import hash_password


def reset(email: str, new_password: str) -> None:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email.strip().lower()).first()
        if not user:
            print(f"[ERROR] No user found with email: {email}")
            print("       Available users:")
            for u in db.query(User).all():
                print(f"         - {u.email} (role: {u.role})")
            return

        user.hashed_password = hash_password(new_password)
        db.commit()
        print(f"[OK] Password for {user.email} has been reset successfully.")
        print(f"     Role: {user.role}")
    finally:
        db.close()


def list_users() -> None:
    db = SessionLocal()
    try:
        users = db.query(User).all()
        print("\nUsers in database:")
        for u in users:
            print(f"  - {u.email}  role={u.role}")
        print()
    finally:
        db.close()


if __name__ == "__main__":
    if len(sys.argv) == 1:
        # Interactive mode
        list_users()
        email    = input("Email to reset: ").strip()
        password = input("New password:   ").strip()
        if not email or not password:
            print("[ERROR] Email and password cannot be empty.")
            sys.exit(1)
        reset(email, password)
    elif len(sys.argv) == 3:
        reset(sys.argv[1], sys.argv[2])
    else:
        print("Usage: python reset_password.py [email] [new_password]")
        print("       python reset_password.py  (interactive)")
        sys.exit(1)
