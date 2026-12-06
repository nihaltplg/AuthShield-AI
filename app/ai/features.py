"""Shared versioned feature schema for synthetic data and application events."""
from sqlalchemy import func

from app.detection.brute_force import WINDOW_SECONDS, window_start
from app.models import LoginEvent


SCHEMA_VERSION = 2
MEASURES = (
    "failed_login_count", "success_count", "failure_ratio", "attempts_per_minute",
    "unique_username_count", "unique_ip_count",
)
FEATURE_NAMES = tuple(f"{scope}_{window}_{name}" for scope in ("ip", "user")
                      for window in WINDOW_SECONDS for name in MEASURES)


def window_features(failed, successful, users, ips, window):
    attempts = failed + successful
    return (failed, successful, failed / attempts if attempts else 0.0,
            attempts * 60 / window, users, ips)


def features_for_login_event(session, login_event):
    values = []
    for scope in (LoginEvent.ip_address == login_event.ip_address, LoginEvent.username == login_event.username):
        for window in WINDOW_SECONDS:
            failed, successful, users, ips = session.query(
                func.count().filter(LoginEvent.success.is_(False)),
                func.count().filter(LoginEvent.success.is_(True)),
                func.count(func.distinct(LoginEvent.username)),
                func.count(func.distinct(LoginEvent.ip_address)),
            ).filter(
                LoginEvent.application_id == login_event.application_id, scope,
                LoginEvent.timestamp >= window_start(login_event.timestamp, window),
                LoginEvent.timestamp <= login_event.timestamp,
                LoginEvent.id <= login_event.id,
            ).one()
            values.extend(window_features(failed, successful, users, ips, window))
    return dict(zip(FEATURE_NAMES, values, strict=True))
