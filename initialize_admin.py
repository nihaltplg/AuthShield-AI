"""Create the first local AuthShield administrator after making a DB backup.

Run explicitly with: .venv/bin/python initialize_admin.py
This script is intentionally not called by application startup.
"""
import sqlite3
import os
from datetime import datetime, timezone
from pathlib import Path

from app import create_app, db
from app.models import Organization, User


ROOT = Path(__file__).resolve().parent
DATABASE = ROOT / "instance" / "authshield.db"
BACKUP_DIR = ROOT / "instance" / "backups"


def main():
    if not DATABASE.is_file():
        raise SystemExit(f"Database does not exist; refusing to initialize: {DATABASE}")
    BACKUP_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(BACKUP_DIR, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = BACKUP_DIR / f"authshield-before-admin-{stamp}.db"
    suffix = 0
    while True:
        candidate = backup if suffix == 0 else backup.with_name(f"{backup.stem}-{suffix}{backup.suffix}")
        try:
            descriptor = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(descriptor)
            backup = candidate
            break
        except FileExistsError:
            suffix += 1

    try:
        source = sqlite3.connect(f"file:{DATABASE}?mode=ro", uri=True)
        target = sqlite3.connect(backup)
        try:
            source.backup(target)
            target.commit()
        finally:
            target.close()
            source.close()

        if not backup.is_file() or backup.stat().st_size <= 0:
            raise RuntimeError("Backup is empty or missing.")
        os.chmod(backup, 0o600)
        with sqlite3.connect(f"file:{backup}?mode=ro", uri=True) as verification:
            integrity = verification.execute("PRAGMA integrity_check").fetchone()
        if integrity != ("ok",):
            raise RuntimeError(f"Backup integrity check failed: {integrity!r}")
    except Exception as error:
        raise SystemExit(f"Backup or verification failed; refusing account initialization: {error}") from error

    app = create_app({"SQLALCHEMY_DATABASE_URI": f"sqlite:///{DATABASE}"})
    with app.app_context():
        organization = Organization.query.filter_by(name="AuthShield").first()
        user = User.query.filter_by(username="Admin").first()
        if user:
            if organization is None or user.organization_id != organization.id:
                raise SystemExit("Admin exists with a different organization binding; no account changes made.")
            print(f"Admin already exists; retained existing account and organization. Backup: {backup}")
            return
        if organization is None:
            organization = Organization(name="AuthShield")
            db.session.add(organization)
            db.session.flush()
        if User.query.filter_by(email="admin@authshield.local").first():
            raise SystemExit("admin@authshield.local is already in use; no account changes made.")
        user = User(organization_id=organization.id, full_name="AuthShield Admin",
                    username="Admin", email="admin@authshield.local", role="organization_admin")
        user.set_password("admin1234")
        db.session.add(user)
        db.session.commit()
        print(f"Created Admin in AuthShield. Backup: {backup}")


if __name__ == "__main__":
    main()
