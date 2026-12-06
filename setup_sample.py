"""Provision private, persistent local credentials from the signed public sample."""
import hashlib
import os
from pathlib import Path
import secrets
import shlex
from tempfile import TemporaryDirectory

if __name__ == "__main__":
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"

from app import create_app, db
from app.ai.release_bundle import release_bytes
from app.models import Application, User


ROOT = Path(__file__).resolve().parent
LOCAL = ROOT / "instance" / "sample-local"


def write_private(path, contents):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
        file.write(contents)


def provision():
    if LOCAL.exists():
        if not all((LOCAL / name).is_file() for name in ("sample.sqlite3", "local.env", "logins.txt")):
            raise RuntimeError("The existing sample directory is incomplete. Preserve it and inspect before retrying.")
        return

    database_bytes = release_bytes("sample.sqlite3")
    LOCAL.parent.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=LOCAL.parent, prefix="sample-setup-") as temporary:
        directory = Path(temporary) / "ready"
        directory.mkdir(mode=0o700)
        database = directory / "sample.sqlite3"
        with os.fdopen(os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
            stream.write(database_bytes)

        secret = secrets.token_urlsafe(48)
        api_key = "authshield_" + secrets.token_urlsafe(32)
        admin_password, demo_password = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
        panel = create_app({"SECRET_KEY": secret, "AUTHSHIELD_PUBLIC_API_URL": "",
                            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database}"})
        with panel.app_context():
            application = Application.query.order_by(Application.id).first()
            if application is None:
                raise RuntimeError("No sample application in the signed database.")
            user = User(organization_id=application.organization_id, full_name="Örnek Yönetici",
                        username="sample-admin", email="sample-admin@example.test", role="organization_admin")
            user.set_password(admin_password)
            db.session.add(user)
            application.api_key_hash = hashlib.sha256(api_key.encode()).hexdigest()
            application.is_active = True
            db.session.commit()
            db.engine.dispose()

        settings = {"SECRET_KEY": secret, "DEMO_SECRET_KEY": secrets.token_urlsafe(48),
                    "DEMO_USERNAME": "demo", "DEMO_PASSWORD": demo_password,
                    "AUTHSHIELD_API_KEY": api_key}
        write_private(directory / "local.env", "".join(f"{name}={shlex.quote(value)}\n"
                                                        for name, value in settings.items()))
        write_private(directory / "logins.txt",
                      f"AuthShield: sample-admin / {admin_password}\nDemo: demo / {demo_password}\n")
        try:
            directory.rename(LOCAL)
        except OSError:
            if not all((LOCAL / name).is_file() for name in ("sample.sqlite3", "local.env", "logins.txt")):
                raise


if __name__ == "__main__":
    provision()
    print("Yerel örnek giriş bilgileri instance/sample-local/logins.txt dosyasında.")
