import hmac
import os
import sqlite3
import secrets
from urllib.parse import urlsplit

from sqlalchemy import event, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from flask import Flask, jsonify, redirect, request, session, url_for
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect
from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTANCE_DIR = os.path.join(PROJECT_ROOT, "instance")


def persistent_secret_key():
    configured = os.getenv("SECRET_KEY")
    if configured:
        return configured
    os.makedirs(INSTANCE_DIR, mode=0o700, exist_ok=True)
    path = os.path.join(INSTANCE_DIR, "authshield.secret")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(path, "r", encoding="ascii") as secret_file:
            return secret_file.read().strip()
    value = secrets.token_urlsafe(48)
    with os.fdopen(descriptor, "w", encoding="ascii") as secret_file:
        secret_file.write(value + "\n")
    return value

db = SQLAlchemy()
csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Bu sayfaya erişmek için giriş yapmalısınız."
login_manager.login_message_category = "warning"


@event.listens_for(Engine, "connect")
def enable_sqlite_foreign_keys(connection, _):
    if isinstance(connection, sqlite3.Connection):
        connection.execute("PRAGMA foreign_keys=ON")


def create_app(config=None):
    app = Flask(__name__)
    production = os.getenv("APP_ENV", "development").lower() == "production"
    app.config.from_mapping(
        SECRET_KEY=persistent_secret_key(),
        SESSION_COOKIE_NAME="authshield_session",
        AUTHSHIELD_PUBLIC_API_URL=os.getenv("AUTHSHIELD_PUBLIC_API_URL"),
        SESSION_COOKIE_SECURE=production,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///" + os.path.join(INSTANCE_DIR, "authshield.db")),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        WTF_CSRF_ENABLED=True,
    )
    if config:
        app.config.update(config)

    secret = app.config["SECRET_KEY"]
    if not secret or (not app.testing and len(secret) < 32):
        raise RuntimeError("SECRET_KEY must be set to a random secret of at least 32 characters.")
    if production:
        app.config["DEBUG"] = False

    public_url = (app.config["AUTHSHIELD_PUBLIC_API_URL"] or "").strip().rstrip("/")
    if public_url:
        try:
            parsed = urlsplit(public_url)
            valid_public_url = (
                parsed.scheme in ("http", "https")
                and parsed.hostname
                and parsed.username is None
                and "?" not in public_url
                and "#" not in public_url
                and not any(character.isspace() for character in public_url)
                and (parsed.port is None or 0 < parsed.port <= 65535)
            )
        except ValueError:
            valid_public_url = False
        if not valid_public_url:
            raise RuntimeError("AUTHSHIELD_PUBLIC_API_URL must be an HTTP(S) URL without credentials, query or fragment.")
    app.config["AUTHSHIELD_PUBLIC_API_URL"] = public_url

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Kimlik doğrulaması gereklidir."}), 401
        return redirect(url_for("auth.login"))

    from app import models
    from app.security import password_session_stamp

    @login_manager.user_loader
    def load_user(user_id):
        user = db.session.get(models.User, int(user_id))
        stamp = session.get("password_stamp")
        if user is None or not isinstance(stamp, str) or not hmac.compare_digest(stamp, password_session_stamp(user)):
            return None
        return user

    from app.auth.routes import auth_bp
    from app.dashboard.routes import dashboard_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)

    from app.dashboard.utils import format_tr
    app.jinja_env.filters["trdatetime"] = lambda value: format_tr(value)

    @app.after_request
    def prevent_sensitive_caching(response):
        if request.path in ("/", "/api/events", "/api/dashboard-stats"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(SQLAlchemyError)
    def database_unavailable(error):
        db.session.rollback()
        app.logger.error("Database operation failed (%s)", type(error).__name__)
        if request.path == "/api/dashboard-stats":
            return jsonify(database_status="Çevrimdışı", ingestion_status="Durum bilinmiyor"), 503
        if request.path.startswith("/api/"):
            return jsonify(error="Veritabanı geçici olarak kullanılamıyor."), 503
        return "Veritabanı geçici olarak kullanılamıyor.", 503

    @app.errorhandler(413)
    def too_large(error):
        if request.path.startswith("/api/"):
            return jsonify(error="İstek boyutu sınırı aşıldı."), 413
        return error

    @app.errorhandler(403)
    def forbidden(error):
        if request.path.startswith("/api/"):
            return jsonify(error="Şirket yöneticisi yetkisi gereklidir."), 403
        return app.jinja_env.get_template("errors/403.html").render(), 403

    @app.errorhandler(404)
    def not_found(error):
        return app.jinja_env.get_template("errors/404.html").render(), 404

    with app.app_context():
        schema = inspect(db.engine)
        if schema.has_table("login_events"):
            columns = {column["name"] for column in schema.get_columns("login_events")}
            indexes = {index["name"] for index in schema.get_indexes("login_events") if index["unique"]}
            if "event_id" not in columns or "ux_login_events_application_event_id" not in indexes:
                raise RuntimeError("Run the SQLite migrations before starting AuthShield AI.")
        if schema.has_table("alerts"):
            alert_columns = {column["name"] for column in schema.get_columns("alerts")}
            if not {"risk_score", "ml_probability"} <= alert_columns or not schema.has_table("managed_ips"):
                raise RuntimeError("Run migrate_v5.py before starting AuthShield AI.")
            v6_columns = {"ml_class", "window_seconds", "distinct_usernames", "distinct_ips", "last_event_id"}
            v6_tables = {"alert_status_changes", "block_policies", "temporary_blocks"}
            if not v6_columns <= alert_columns or not v6_tables <= set(schema.get_table_names()):
                raise RuntimeError("Run migrate_v6.py with the explicit SQLite database path.")
        db.create_all()

    return app
