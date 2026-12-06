"""Optional post-commit classifier evidence for persisted login events."""
from sqlalchemy import func, update

from app import db
from app.ai.features import WINDOW_SECONDS, features_for_login_event
from app.ai.predict import model_is_available, predict_event
from app.detection.brute_force import RULES, alert_group, apply_risk, save_evidence, window_start
from app.models import Alert, Application, LoginEvent


ML_RULE_KEY = "ml_random_forest"
ML_ALERT_THRESHOLD = 0.85


def detect_ml_brute_force(event_id):
    if not model_is_available():
        return
    event = db.session.get(LoginEvent, event_id)
    if event is None or event.success:
        return
    application_id = event.application_id
    features = features_for_login_event(db.session, event)
    # Close the read transaction before inference, and acquire the writer only afterwards.
    db.session.rollback()
    prediction = predict_event(features, explain=False)
    if prediction is None:
        return
    active = db.session.execute(update(Application).where(
        Application.id == application_id, Application.is_active.is_(True),
    ).values(last_event_at=Application.last_event_at))
    if active.rowcount != 1:
        db.session.rollback()
        return
    event = db.session.get(LoginEvent, event_id)
    if event is None:
        db.session.rollback()
        return
    rules = Alert.query.filter(
        Alert.application_id == application_id,
        Alert.organization_id == event.application.organization_id,
        Alert.last_event_id == event_id,
        Alert.rule_key != ML_RULE_KEY,
    ).all()
    if rules:
        for alert in rules:
            if alert.status != "resolved":
                apply_risk(alert, prediction)
    elif prediction["class"] == "brute_force" and prediction["probability"] >= ML_ALERT_THRESHOLD:
        window = max(WINDOW_SECONDS)
        later = LoginEvent.query.filter(
            LoginEvent.application_id == application_id, LoginEvent.ip_address == event.ip_address,
            db.or_(LoginEvent.timestamp > event.timestamp,
                   (LoginEvent.timestamp == event.timestamp) & (LoginEvent.id > event.id)),
            LoginEvent.success.is_(False),
        ).first()
        existing = alert_group(event, ML_RULE_KEY).filter(Alert.last_event_id == event_id).first()
        related_rule = any(alert_group(event, rule_key).filter(
            Alert.last_event_at >= window_start(event.timestamp, window),
        ).first() for rule_key in RULES)
        if (later is None and existing is None and not related_rule
                and features[f"ip_{window}_failed_login_count"] >= 5):
            count, users, first = LoginEvent.query.filter(
                LoginEvent.application_id == application_id, LoginEvent.ip_address == event.ip_address,
                LoginEvent.success.is_(False), LoginEvent.timestamp <= event.timestamp,
                LoginEvent.timestamp >= window_start(event.timestamp, window),
                LoginEvent.id <= event.id,
            ).with_entities(func.count(), func.count(func.distinct(LoginEvent.username)),
                            func.min(LoginEvent.timestamp)).one()
            save_evidence(event, ML_RULE_KEY, "Random Forest sinyali", (window, count, users, 1, first), prediction)
    db.session.commit()
