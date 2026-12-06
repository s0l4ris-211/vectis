#!/usr/bin/env python3
"""
One-time cleanup script to reset Vectis to a clean, demo-ready state
before publishing (e.g. pushing to a public GitHub repo).

This is deliberately NOT a UI button or API endpoint: Vectis is a
compliance/audit tool, and a permanent "wipe all audit logs" control
in the live app would itself be a tamper-evidence risk. Running this
script is an explicit, one-off operator action instead.

What it deletes:
  - ALL audit log entries
  - ALL targets (cascades: endpoints, scans, findings, auth config,
    manual/repeater request history)
  - ALL test suites
  - Specific users, by email, that you pass as arguments

What it does NOT touch:
  - The admin account used to run this script
  - Any user you don't explicitly name

Usage (run inside the backend container):
  docker exec -it apisec_backend python reset_demo_state.py efad@apisec.io israt@apisec.io

  Add --yes to skip the confirmation prompt (for non-interactive use):
  docker exec -it apisec_backend python reset_demo_state.py efad@apisec.io israt@apisec.io --yes

With no email arguments, it only clears audit logs, targets, and test
suites - no users are deleted.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.database import SessionLocal
from app.models import AuditLog, Target, TestSuite, User


def main():
    args = [a for a in sys.argv[1:] if a != "--yes"]
    auto_yes = "--yes" in sys.argv[1:]
    emails_to_delete = [e.strip().lower() for e in args]

    db = SessionLocal()
    try:
        audit_count = db.query(AuditLog).count()
        target_count = db.query(Target).count()
        suite_count = db.query(TestSuite).count()
        targets = db.query(Target).all()
        users_found = []
        users_missing = []
        for email in emails_to_delete:
            u = db.query(User).filter(User.email == email).first()
            (users_found if u else users_missing).append(email)

        print("This will permanently delete:")
        print(f"  - {audit_count} audit log entr{'y' if audit_count == 1 else 'ies'}")
        print(f"  - {target_count} target(s): {', '.join(t.name for t in targets) or '(none)'}")
        print(f"    (cascades: their endpoints, scans, findings, auth config, repeater history)")
        print(f"  - {suite_count} test suite(s)")
        if users_found:
            print(f"  - {len(users_found)} user(s): {', '.join(users_found)}")
        if users_missing:
            print(f"  [!] Not found (skipped): {', '.join(users_missing)}")
        print()

        if not auto_yes:
            confirm = input("Type 'yes' to proceed: ").strip().lower()
            if confirm != "yes":
                print("Aborted - nothing was deleted.")
                return

        # Order matters: targets first (cascades scans), THEN test suites
        # (now nothing references them via Scan.test_suite_id), then users,
        # then audit logs last.
        for t in targets:
            db.delete(t)
        db.commit()
        print(f"Deleted {target_count} target(s) and all related records.")

        suites = db.query(TestSuite).all()
        for s in suites:
            db.delete(s)
        db.commit()
        print(f"Deleted {suite_count} test suite(s).")

        for email in users_found:
            u = db.query(User).filter(User.email == email).first()
            if u:
                db.delete(u)
        db.commit()
        if users_found:
            print(f"Deleted {len(users_found)} user(s).")

        audit_deleted = db.query(AuditLog).delete()
        db.commit()
        print(f"Deleted {audit_deleted} audit log entr{'y' if audit_deleted == 1 else 'ies'}.")

        print("\nDone - Vectis is now in a clean demo state.")

    except Exception as e:
        db.rollback()
        print(f"\n[ERROR] Cleanup failed, rolled back: {e}")
        raise
    finally:
        db.close()


if __name__ == "__main__":
    main()
