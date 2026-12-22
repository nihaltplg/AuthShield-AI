import csv
import io
from datetime import datetime, timedelta, timezone

from app import db
from app.models import Alert, LoginEvent, User
from test_alerts import _add_alert
from test_enterprise import login, register
from test_security_and_migration import csrf as csrf_token_from
from test_security_and_migration import event, integrate


def test_events_empty_json_and_mount_aware_api_url(client):
    assert client.get("/api/events").status_code == 401
    register(client)
    login(client)
    page = client.get("/events", environ_overrides={"SCRIPT_NAME": "/soc"})
    assert b'data-events-url="/soc/api/events"' in page.data
    response = client.get("/api/events")
    assert response.status_code == 200
    assert response.json == {"events": [], "page": 1, "pages": 0, "total": 0}
    assert response.headers["Cache-Control"] == "no-store"


def test_integration_uses_relative_route_without_trusted_server_origin(client):
    register(client)
    login(client)
    cookie = client.get_cookie(client.application.config["SESSION_COOKIE_NAME"])
    client.set_cookie(cookie.key, cookie.value, domain="untrusted.example")
    result = client.get("/integrations", base_url="http://untrusted.example:5001")
    assert result.status_code == 200
    assert b'id="integration-endpoint">/api/v1/events/login</code>' in result.data
    assert b"untrusted.example" not in result.data


def test_alert_filters_apply_together_and_summary_is_company_scoped(app):
    client, other = app.test_client(), app.test_client()
    register(client)
    login(client)
    integrate(client, "Own site")
    register(other, "Other company", "otheradmin", "other@example.com")
    login(other, "otheradmin")
    integrate(other, "Other site")
    own = _add_alert(app, "A Şirketi", "Own site", "Critical alert")
    secondary = _add_alert(app, "A Şirketi", "Own site", "Secondary alert")
    foreign = _add_alert(app, "Other company", "Other site", "Foreign alert")
    with app.app_context():
        db.session.get(Alert, own).severity = "critical"
        db.session.get(Alert, secondary).status = "resolved"
        db.session.get(Alert, foreign).severity = "critical"
        db.session.commit()
    result = client.get("/alerts", query_string={"search": "target-user", "severity": "critical", "status": "open"})
    assert result.status_code == 200
    assert b"Critical alert" in result.data
    assert b"Secondary alert" not in result.data
    assert b"Foreign alert" not in result.data
    assert b'id="alert-total">2<' in result.data
    assert b'id="alert-critical">1<' in result.data
    assert b'id="alert-resolved">1<' in result.data
    assert b"Critical alert" not in client.get("/alerts?search=unmatched").data
    assert b"Critical alert" in client.get("/alerts?search=192.0.2.10").data
    result = client.patch(f"/api/alerts/{own}/status", json={"status": "investigating"})
    assert result.json["summary"] == {"total": 2, "unresolved": 1, "critical": 1, "investigating": 1, "resolved": 1}


def test_report_uses_istanbul_midnight_and_discloses_truncation(client, monkeypatch):
    monkeypatch.setattr("app.dashboard.routes.CSV_ROW_LIMIT", 1)
    register(client)
    login(client)
    _, key = integrate(client, "Report site")
    for event_id, timestamp in (
        ("before", "2025-01-01T20:59:59Z"),
        ("start", "2025-01-01T21:00:00Z"),
        ("inside", "2025-01-02T20:59:59Z"),
        ("after", "2025-01-02T21:00:00Z"),
    ):
        assert event(client, key, event_id=event_id, timestamp=timestamp).status_code == 201
    periods = {"from": "2025-01-02", "to": "2025-01-02"}
    report = client.get("/reports", query_string=periods)
    assert report.status_code == 200
    assert "CSV sınırı aşıldı".encode() in report.data
    assert "02.01.2025 · 2 başarılı · 0 başarısız".encode() in report.data
    response = client.get("/reports/export.csv", query_string=periods)
    rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
    assert response.headers["X-Report-Truncated"] == "true"
    assert [entry["event_id"] for entry in rows] == ["start"]
    assert rows[0]["timestamp_istanbul"] == "2025-01-02T00:00:00+03:00"


def test_dashboard_reports_stale_ingestion(client, app):
    register(client)
    login(client)
    _, key = integrate(client, "Stale site")
    assert event(client, key).status_code == 201
    with app.app_context():
        record = LoginEvent.query.one()
        record.received_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=2)
        db.session.commit()
    stats = client.get("/api/dashboard-stats").json
    assert stats["connected_apps"] == 0
    assert stats["ingestion_status"] == "Son 24 saatte olay alınmadı"
    assert stats["rule_status"] == "Etkin"
    assert stats["database_status"] == "Çevrimiçi"


def test_password_change_verifies_current_password_and_revokes_existing_sessions(client, app):
    register(client)
    other_session = app.test_client()
    login(client)
    login(other_session)
    payload = {
        "current_password": "incorrect",
        "new_password": "UpdatedPassword123",
        "confirm_password": "UpdatedPassword123",
    }
    wrong = client.post("/settings/password", data=payload)
    assert wrong.status_code == 200
    assert "Mevcut parola hatalı.".encode() in wrong.data
    assert other_session.get("/api/events").status_code == 200
    payload["current_password"] = "StrongPass123"
    response = client.post("/settings/password", data=payload)
    assert response.status_code == 302
    assert response.location.endswith("/login")
    assert client.get("/api/events").status_code == 401
    assert other_session.get("/api/events").status_code == 401
    assert login(client).status_code == 200
    assert login(client, password=payload["new_password"]).status_code == 302
    with app.app_context():
        account = User.query.one()
        assert account.password_hash != payload["new_password"]
        assert account.check_password(payload["new_password"])


def test_password_change_requires_csrf_admin_role_and_fresh_session(client, app):
    register(client)
    login(client)
    app.config["WTF_CSRF_ENABLED"] = True
    payload = {"current_password": "StrongPass123", "new_password": "NewStrong123", "confirm_password": "NewStrong123"}
    assert client.post("/settings/password", data=payload).status_code == 400
    payload["csrf_token"] = csrf_token_from(client.get("/settings"))
    with client.session_transaction() as session:
        session["_fresh"] = False
    assert client.post("/settings/password", data=payload).status_code == 401
    with app.app_context():
        User.query.one().role = "member"
        db.session.commit()
    assert client.post("/settings/password", data=payload).status_code == 403


def test_model_page_without_artifact_omits_training_and_dataset_instructions(client):
    register(client)
    login(client)
    page = client.get("/ai-model")
    assert page.status_code == 200
    assert b"Model bulunamad" in page.data
    assert b"CIC-IDS2017" not in page.data
    assert b"python -m app.ai" not in page.data
    assert b"Accuracy" in page.data


def test_model_page_shows_metadata_prediction_and_persisted_risk_without_training(client, app, monkeypatch):
    register(client)
    login(client)
    _, key = integrate(client, "Model site")
    assert event(client, key, success=False, ip_address="192.0.2.10").status_code == 201
    alert_id = _add_alert(app, "A Şirketi", "Model site", "Model-supported alert")
    with app.app_context():
        alert = db.session.get(Alert, alert_id)
        recorded = LoginEvent.query.one()
        alert.last_event_at = recorded.timestamp
        alert.last_event_id = recorded.id
        alert.ml_probability = 0.83
        alert.risk_score = 76
        db.session.commit()
    monkeypatch.setattr("app.dashboard.routes.model_is_available", lambda: True)
    monkeypatch.setattr("app.dashboard.routes.model_metadata", lambda: {
        "tree_count": 150, "training_samples": 240, "class_count": 2,
    })
    monkeypatch.setattr("app.dashboard.routes.evaluate_model", lambda: None)
    monkeypatch.setattr("app.dashboard.routes.global_shap_summary", lambda: {
        "available": True,
        "sample_count": 20,
        "features": [{"label": "Başarısız giriş sayısı", "mean_abs_shap": 0.125}],
    })
    monkeypatch.setattr("app.dashboard.routes.predict_event", lambda features: {
        "class": "brute_force", "probability": 0.83,
        "explanation": {"available": False, "message": "SHAP kullanılamıyor."},
    })
    page = client.get("/ai-model")
    assert page.status_code == 200
    assert "Karar ağacı</span><strong>150".encode() in page.data
    assert "Eğitim örneği</span><strong>240".encode() in page.data
    assert "Sınıf</span><strong>2".encode() in page.data
    assert b"83.0% model" in page.data
    assert b"76/100" in page.data
    assert b"xai-fill global" in page.data
