"""Back up the main DB and provision the local Demo-Company integration once."""
import hashlib
import os
from pathlib import Path
import secrets
import sqlite3
from datetime import datetime, timezone

from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parent
DB = ROOT / "instance" / "authshield.db"
ENV = ROOT / ".env.team-local-demo"
BACKUPS = ROOT / "instance" / "backups"
ENDPOINT = "http://127.0.0.1:5001/api/v1/events/login"


def backup_database():
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(BACKUPS, 0o700)
    stem = "authshield-pre-demo-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    n = 0
    while True:
        dest = BACKUPS / (f"{stem}{'-' + str(n) if n else ''}.db")
        try:
            fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            break
        except FileExistsError:
            n += 1
    try:
        with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as source, sqlite3.connect(dest) as target:
            source.backup(target)
        if dest.stat().st_size == 0:
            raise RuntimeError("empty backup")
        with sqlite3.connect(f"file:{dest}?mode=ro", uri=True) as check:
            if check.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise RuntimeError("backup integrity check failed")
        os.chmod(dest, 0o600)
        return dest
    except Exception:
        dest.unlink(missing_ok=True)
        raise


def main():
    if ENV.exists():
        raise SystemExit(".env.team-local-demo exists; refusing to overwrite existing credentials.")
    if not DB.is_file():
        raise SystemExit("Main AuthShield database is missing.")
    backup = backup_database()
    username = "demo"
    password = secrets.token_urlsafe(24)
    demo_secret = secrets.token_urlsafe(48)
    raw_key = "authshield_" + secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw_key.encode()).hexdigest()

    # Use the project's SQLAlchemy models and the same key/hash format as the panel route.
    from app import create_app, db
    from app.models import Application, Organization
    app = create_app({"SQLALCHEMY_DATABASE_URI": f"sqlite:///{DB}"})
    with app.app_context():
        org = Organization.query.filter_by(name="AuthShield").first()
        if org is None:
            raise SystemExit("AuthShield organization is missing; no integration created.")
        integration = Application.query.filter_by(organization_id=org.id, name="Demo-Company").first()
        if integration is not None:
            raise SystemExit("Demo-Company integration already exists but its raw key is unavailable; refusing to rotate it.")
        integration = Application(organization_id=org.id, name="Demo-Company", domain="http://127.0.0.1:5002",
                                  api_key_hash=digest, is_active=True)
        db.session.add(integration)
        db.session.commit()

    content = (f"DEMO_SECRET_KEY={demo_secret}\nDEMO_USERNAME={username}\nDEMO_PASSWORD={password}\n"
               f"AUTHSHIELD_API_KEY={raw_key}\nAUTHSHIELD_ENDPOINT={ENDPOINT}\nDEMO_PORT=5002\n")
    try:
        fd = os.open(ENV, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        raise SystemExit(f"Integration created, but local env creation failed. Preserve backup at {backup} and do not rotate the key.")
    print(f"Backup verified: {backup}")
    print(f"Demo login username: {username}")
    print(f"Demo login password: {password}")


if __name__ == "__main__":
    main()
