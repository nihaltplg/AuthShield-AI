"""Application-scoped rule evaluations serialized by the ingestion transaction."""
from datetime import datetime, timedelta

from sqlalchemy import func

from app import db
from app.detection.risk import hybrid_risk_score, severity_for_score
from app.models import Alert, LoginEvent


WINDOW_SECONDS = (30, 300)
RULES = {
    "failed_login_burst": {
        "title": "IP odaklı yoğun parola denemesi", "windows": ((30, 10), (300, 24)),
        "distinct_username_threshold": 1,
        "description": "Aynı IP adresinden gelen yoğun başarısız girişler.",
    },
    "failed_login_user_spray": {
        "title": "Birden fazla kullanıcıya parola denemesi", "windows": ((30, 10), (300, 20)),
        "distinct_username_threshold": 5,
        "description": "Aynı IP adresinden birden çok hesaba yönelik denemeler.",
    },
    "failed_login_username_burst": {
        "title": "Aynı kullanıcıya yoğun parola denemesi", "windows": ((30, 10), (300, 18)),
        "distinct_username_threshold": 1,
        "description": "Bir hesabı hedefleyen tek veya çok kaynaklı denemeler.",
    },
}


def window_start(timestamp, seconds):
    return timestamp - min(timedelta(seconds=seconds), timestamp - datetime.min)


def alert_group(event, rule_key):
    query = Alert.query.filter_by(
        organization_id=event.application.organization_id,
        application_id=event.application_id,
        rule_key=rule_key,
    )
    if rule_key == "failed_login_username_burst":
        return query.filter_by(source_ip=None, username=event.username)
    return query.filter_by(source_ip=event.ip_address)


def save_evidence(event, rule_key, title, evidence, prediction=None):
    window, count, users, sources, first = evidence
    latest = alert_group(event, rule_key).order_by(Alert.last_event_at.desc(), Alert.id.desc()).first()
    if latest is not None and (latest.last_event_at, latest.last_event_id or 0) > (event.timestamp, event.id):
        return None
    if latest is not None and latest.last_event_at >= window_start(event.timestamp, max(WINDOW_SECONDS)):
        if latest.status == "resolved":
            return None
        alert = latest
    else:
        alert = Alert(
            organization_id=event.application.organization_id, application_id=event.application_id,
            rule_key=rule_key, title=title, source_ip=(
                None if rule_key == "failed_login_username_burst" else event.ip_address
            ),
        )
        db.session.add(alert)
    alert.username = event.username
    alert.first_event_at = first
    alert.last_event_at = event.timestamp
    alert.last_event_id = event.id
    alert.window_seconds = window
    alert.event_count = count
    alert.distinct_usernames = users
    alert.distinct_ips = sources
    alert.description = (
        f"{window} saniyede {count} başarısız giriş, {users} farklı kullanıcı ve {sources} kaynak IP."
    )
    apply_risk(alert, prediction)
    return alert


def apply_risk(alert, prediction):
    alert.ml_class = prediction["class"] if prediction else None
    alert.ml_probability = prediction["probability"] if prediction else None
    alert.risk_score = hybrid_risk_score(
        alert.rule_key, alert.event_count, alert.distinct_usernames or 1,
        alert.ml_class, alert.ml_probability,
    )
    alert.severity = severity_for_score(alert.risk_score)


def detect_brute_force(event):
    if event.success:
        return []
    alerts = []
    query = LoginEvent.query.filter(
        LoginEvent.application_id == event.application_id,
        LoginEvent.timestamp <= event.timestamp,
    )
    evidence_by_scope = {}
    for rule_key, rule in RULES.items():
        by_username = rule_key == "failed_login_username_burst"
        if by_username not in evidence_by_scope:
            scoped = query.filter(LoginEvent.username == event.username if by_username
                                  else LoginEvent.ip_address == event.ip_address)
            evidence_by_scope[by_username] = {}
            for window in WINDOW_SECONDS:
                count, users, ips, first = scoped.filter(
                    LoginEvent.timestamp >= window_start(event.timestamp, window),
                    LoginEvent.success.is_(False),
                ).with_entities(
                    func.count(LoginEvent.id), func.count(func.distinct(LoginEvent.username)),
                    func.count(func.distinct(LoginEvent.ip_address)), func.min(LoginEvent.timestamp),
                ).one()
                evidence_by_scope[by_username][window] = (window, count, users, ips, first)
        for window, threshold in rule["windows"]:
            evidence = evidence_by_scope[by_username][window]
            if evidence[1] >= threshold and evidence[2] >= rule["distinct_username_threshold"]:
                alert = save_evidence(event, rule_key, rule["title"], evidence)
                if alert is not None:
                    alerts.append(alert)
                break
    return alerts
