from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app import db


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Organization(db.Model):
    __tablename__ = "organizations"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    users = db.relationship("User", back_populates="organization", cascade="all, delete-orphan")
    applications = db.relationship("Application", back_populates="organization", cascade="all, delete-orphan")


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    full_name = db.Column(db.String(160), nullable=False)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(30), nullable=False, default="organization_admin")
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)

    organization = db.relationship("Organization", back_populates="users")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == "organization_admin"


class Application(db.Model):
    __tablename__ = "applications"

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False)
    domain = db.Column(db.String(255), nullable=False, index=True)
    api_key_hash = db.Column(db.String(64), unique=True, nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    last_event_at = db.Column(db.DateTime, nullable=True)

    organization = db.relationship("Organization", back_populates="applications")
    events = db.relationship("LoginEvent", back_populates="application", cascade="all, delete-orphan")


class LoginEvent(db.Model):
    __tablename__ = "login_events"
    __table_args__ = (
        db.Index("ux_login_events_application_event_id", "application_id", "event_id", unique=True),
    )

    id = db.Column(db.Integer, primary_key=True)
    application_id = db.Column(db.Integer, db.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    username = db.Column(db.String(80), nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    timestamp = db.Column(db.DateTime, nullable=False, index=True)
    event_id = db.Column(db.String(128), nullable=True)
    received_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    success = db.Column(db.Boolean, nullable=False, index=True)

    application = db.relationship("Application", back_populates="events")


class RateLimit(db.Model):
    __tablename__ = "rate_limits"

    key = db.Column(db.String(64), primary_key=True)
    expires = db.Column(db.Integer, nullable=False, index=True)
    count = db.Column(db.Integer, nullable=False)
