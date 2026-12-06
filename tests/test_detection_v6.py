from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta
import sqlite3

import pytest

from app import create_app, db
from app.ai.artifacts import MAGIC
from app.ai.predict import load_model
from app.ai.synthetic_data import make_synthetic_dataset
from app.models import Alert, AlertStatusChange, Application, LoginEvent, TemporaryBlock, User
from migrate_v6 import migrate
from test_enterprise import login, register
from test_security_and_migration import event, integrate


BASE = datetime(2025, 1, 2, 10)
ADDRESS = "192.0.2.31"
CHECK = "/api/v1/ip-blocks/check"


def send(client, key, index, offset=0, *, success=False, ip=ADDRESS, username="target"):
    return event(client, key, event_id=f"case-{index}", success=success, ip_address=ip,
                 username=username, timestamp=(BASE + timedelta(seconds=offset)).isoformat() + "Z")


def status(client, key, ip=ADDRESS):
    return client.post(CHECK, json={"ip_address": ip}, headers={"Authorization": f"Bearer {key}"})


@pytest.mark.parametrize(("offset", "count", "rule_window"), [
    (30, 10, 30), (31, 10, None), (300, 24, 300), (301, 24, None),
])
def test_rule_window_includes_exact_boundary(client, app, offset, count, rule_window):
    register(client)
    login(client)
    _, key = integrate(client, "Boundary site")
    for index in range(count):
        # One outside-or-boundary record and the remaining records spread through the window.
        timestamp = round(index * offset / (count - 1))
        assert send(client, key, index, timestamp).status_code == 201
    with app.app_context():
        rule = Alert.query.filter_by(rule_key="failed_login_burst").first()
        assert (rule.window_seconds if rule else None) == rule_window


def test_delayed_event_preserves_newer_evidence_and_investigating_stays_grouped(client, app):
    register(client)
    login(client)
    _, key = integrate(client, "Grouped site")
    for index in range(10):
        assert send(client, key, index, 20).status_code == 201
    with app.app_context():
        alert_id = Alert.query.filter_by(rule_key="failed_login_burst").one().id
        actor_id = User.query.one().id
    assert client.patch(f"/api/alerts/{alert_id}/status", json={"status": "investigating"}).status_code == 200
    for index in range(10, 20):
        assert send(client, key, index, 19).status_code == 201
    with app.app_context():
        alert = db.session.get(Alert, alert_id)
        assert alert.event_count == 10
        assert alert.last_event_at == BASE + timedelta(seconds=20)
        audit = AlertStatusChange.query.one()
        assert (audit.administrator_id, audit.old_status, audit.new_status) == (actor_id, "open", "investigating")
    assert send(client, key, 20, 21).status_code == 201
    with app.app_context():
        assert Alert.query.filter_by(rule_key="failed_login_burst").one().event_count == 21
    assert client.patch(f"/api/alerts/{alert_id}/status", json={"status": "resolved"}).status_code == 200
    assert send(client, key, 21, 22).status_code == 201
    with app.app_context():
        assert Alert.query.filter_by(rule_key="failed_login_burst").one().event_count == 21
        assert AlertStatusChange.query.count() == 2


def test_file_database_serializes_simultaneous_threshold_crossing(tmp_path):
    app = create_app({
        "TESTING": True, "WTF_CSRF_ENABLED": False, "SECRET_KEY": "fixture-only",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'concurrency.sqlite3'}",
    })
    client = app.test_client()
    register(client)
    login(client)
    _, key = integrate(client, "Concurrent site")
    for index in range(9):
        assert send(client, key, index).status_code == 201

    def receive(index):
        return send(app.test_client(), key, index).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(receive, range(9, 15))) == [201] * 6
    with app.app_context():
        assert LoginEvent.query.count() == 15
        assert Alert.query.filter_by(rule_key="failed_login_burst").one().event_count == 15


def test_model_failure_keeps_event_and_rule_saved(client, app, monkeypatch):
    register(client)
    login(client)
    _, key = integrate(client, "Model failure site")

    def fail_after_commit(event_id):
        assert db.session.get(LoginEvent, event_id) is not None
        raise RuntimeError("Synthetic inference failure")

    monkeypatch.setattr("app.dashboard.routes.detect_ml_brute_force", fail_after_commit)
    for index in range(10):
        assert send(client, key, index).status_code == 201
    with app.app_context():
        assert LoginEvent.query.count() == 10
        assert Alert.query.filter_by(rule_key="failed_login_burst").one().event_count == 10


def test_inference_uses_class_probability_without_shap_or_score_accumulation(client, app, monkeypatch):
    from app.ai.detection import detect_ml_brute_force

    register(client)
    login(client)
    _, key = integrate(client, "Class evidence site")
    for index in range(10):
        assert send(client, key, index).status_code == 201
    monkeypatch.setattr("app.ai.detection.model_is_available", lambda: True)

    def predict(_, *, explain):
        assert not explain
        assert not db.session().in_transaction()
        return {"class": "brute_force", "probability": 1.0}

    monkeypatch.setattr("app.ai.detection.predict_event", predict)
    with app.app_context():
        alert = Alert.query.filter_by(rule_key="failed_login_burst").one()
        event_id, original = alert.last_event_id, alert.risk_score
        detect_ml_brute_force(event_id)
        detect_ml_brute_force(event_id)
        assert alert.risk_score == original + 12
        assert (alert.ml_class, alert.ml_probability, alert.event_count) == ("brute_force", 1.0, 10)
        assert Alert.query.filter_by(rule_key="ml_random_forest").count() == 0


def test_manual_block_expires_is_revocable_and_is_scoped_to_key(client, app, monkeypatch):
    register(client)
    login(client)
    _, first = integrate(client, "First app")
    _, second = integrate(client, "Second app")
    other = app.test_client()
    register(other, "Other org", "outside", "outside@example.com")
    login(other, "outside")
    _, foreign = integrate(other, "Foreign app")
    now = BASE
    monkeypatch.setattr("app.dashboard.routes.utc_now", lambda: now)
    urls = "/api/ip-management/applications"
    payload = {"ip_address": ADDRESS, "reason": "Synthetic verification", "duration_seconds": 60}
    assert client.post(f"{urls}/3/blocks", json=payload).status_code == 404
    assert other.post(f"{urls}/1/blocks", json=payload).status_code == 404
    result = client.post(f"{urls}/1/blocks", json=payload)
    assert result.status_code == 201
    block_id = result.json["id"]
    page = client.get("/ip-management")
    assert page.status_code == 200
    assert b"Synthetic verification" in page.data
    assert b"Karar etkin" in page.data
    assert b"Synthetic verification" not in other.get("/ip-management").data
    assert status(other, foreign).json["blocked"] is False
    assert status(client, second).json["blocked"] is False
    assert status(client, first, "::ffff:" + ADDRESS).json["blocked"] is True
    assert client.post(CHECK, json={"ip_address": ADDRESS}).status_code == 401
    assert status(client, first, "bogus").status_code == 400
    assert status(client, first).headers["Cache-Control"] == "no-store"
    revoke = f"/api/ip-management/blocks/{block_id}"
    assert other.delete(revoke).status_code == 404
    now += timedelta(seconds=60)
    assert status(client, first).json["blocked"] is False
    result = client.post(f"{urls}/1/blocks", json=payload)
    assert result.status_code == 201
    assert client.delete(f"/api/ip-management/blocks/{result.json['id']}").status_code == 200
    assert status(client, first).json["blocked"] is False
    with app.app_context():
        assert db.session.get(TemporaryBlock, result.json["id"]).revoked_by == 1


def test_automatic_block_requires_opt_in_recent_critical_evidence_and_no_success(client, app, monkeypatch):
    register(client)
    login(client)
    _, first = integrate(client, "Protected app")
    _, second = integrate(client, "Not opted in")
    monkeypatch.setattr("app.dashboard.routes.utc_now", lambda: BASE)
    assert client.put("/api/ip-management/applications/1/policy",
                      json={"enabled": True, "duration_seconds": 120}).status_code == 200
    # These are synthetic JSON field values; the test client makes no network connections.
    candidate_ip = "8.8.8.8"
    clean_ip = "1.1.1.1"
    assert send(client, first, "success", ip=clean_ip, success=True).status_code == 201
    for index in range(16):
        username = f"target-{index % 7}"
        assert send(client, first, f"candidate-{index}", ip=candidate_ip, username=username).status_code == 201
        assert send(client, first, f"clean-{index}", ip=clean_ip, username=username).status_code == 201
        assert send(client, second, index, ip=candidate_ip, username=username).status_code == 201
    assert status(client, first, candidate_ip).json["blocked"] is True
    assert status(client, second, candidate_ip).json["blocked"] is False
    assert status(client, first, clean_ip).json["blocked"] is False
    with app.app_context():
        block = TemporaryBlock.query.one()
        assert (block.source, block.expires_at) == ("auto", BASE + timedelta(seconds=120))
        assert db.session.get(Alert, block.alert_id).risk_score >= 80


def test_model_splits_are_disjoint_even_if_seeds_match():
    buckets = []
    for split in ("train", "validation", "evaluation", "explanation"):
        rows, _, _ = make_synthetic_dataset(20, 7, split=split)
        buckets.append(set(map(tuple, rows)))
    assert len(set.union(*buckets)) == sum(map(len, buckets))


def test_unsigned_or_untrusted_model_bytes_never_reach_deserializer(signed_model_directory, monkeypatch):
    import joblib

    def reject_load(_):
        pytest.fail("Untrusted bytes reached deserialization")

    monkeypatch.setattr(joblib, "load", reject_load)
    artifact = signed_model_directory / "untrusted.joblib"
    artifact.write_bytes(MAGIC + b"bad-signature" * 5)
    artifact.chmod(0o600)
    assert load_model(artifact) is None
    alias = signed_model_directory / "alias.joblib"
    alias.symlink_to(artifact)
    assert load_model(alias) is None
    artifact.chmod(0o644)
    assert load_model(artifact) is None


def test_v6_database_migration_preserves_v5_data_and_is_repeatable(tmp_path):
    original = tmp_path / "source.sqlite3"
    config = {"TESTING": True, "WTF_CSRF_ENABLED": False, "SECRET_KEY": "fixture-only"}
    app = create_app(config | {"SQLALCHEMY_DATABASE_URI": f"sqlite:///{original}"})
    client = app.test_client()
    register(client)
    login(client)
    _, key = integrate(client, "Migration site")
    for index in range(10):
        assert send(client, key, index).status_code == 201
    with closing(sqlite3.connect(original)) as conn, conn:
        for table in ("alert_status_changes", "block_policies", "temporary_blocks"):
            conn.execute(f"DROP TABLE {table}")
        for index in ("ix_login_events_app_ip_time", "ix_login_events_app_user_time", "ix_alerts_group_time"):
            conn.execute(f"DROP INDEX {index}")
        new_columns = {"ml_class", "window_seconds", "distinct_usernames", "distinct_ips", "last_event_id"}
        ddl = conn.execute("SELECT sql FROM sqlite_master WHERE name='alerts'").fetchone()[0]
        lines = [line for line in ddl.splitlines() if line.strip().split()[0] not in new_columns
                 and "FOREIGN KEY(last_event_id)" not in line]
        lines[-2] = lines[-2].rstrip().rstrip(",")
        conn.execute("\n".join(lines).replace("CREATE TABLE alerts", "CREATE TABLE old_alerts", 1))
        columns = ", ".join(row[1] for row in conn.execute("PRAGMA table_info(old_alerts)"))
        indexes = [row[0] for row in conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name='alerts' AND sql IS NOT NULL"
        )]
        conn.execute(f"INSERT INTO old_alerts ({columns}) SELECT {columns} FROM alerts")
        conn.execute("DROP TABLE alerts")
        conn.execute("ALTER TABLE old_alerts RENAME TO alerts")
        for index in indexes:
            conn.execute(index)
    copy = tmp_path / "migration-copy.sqlite3"
    with closing(sqlite3.connect(original)) as source, closing(sqlite3.connect(copy)) as target:
        source.backup(target)
    isolated = config | {"SQLALCHEMY_DATABASE_URI": f"sqlite:///{copy}"}
    with pytest.raises(RuntimeError, match="migrate_v6"):
        create_app(isolated)
    backup = migrate(copy)
    assert backup.is_file()
    assert migrate(copy) is None
    migrated = create_app(isolated)
    with migrated.app_context():
        assert LoginEvent.query.count() == 10
        assert Alert.query.count() == 2
        assert User.query.count() == Application.query.count() == 1
        assert Alert.query.filter_by(rule_key="failed_login_burst").one().ml_class is None
    with closing(sqlite3.connect(backup)) as conn:
        assert conn.execute("SELECT count(*) FROM login_events").fetchone() == (10,)
        assert "ml_class" not in {row[1] for row in conn.execute("PRAGMA table_info(alerts)")}


def test_scattered_normal_errors_do_not_open_rule_alarms(client, app):
    register(client)
    login(client)
    _, key = integrate(client, "Normal sign-ins")
    for index in range(25):
        assert send(client, key, index, index * 12, success=index % 3 != 0).status_code == 201
    with app.app_context():
        assert Alert.query.count() == 0


def test_block_admin_csrf_and_lookup_rate_limit(client, app, monkeypatch):
    from test_security_and_migration import csrf

    register(client)
    login(client)
    _, key = integrate(client, "CSRF app")
    app.config["WTF_CSRF_ENABLED"] = True
    url = "/api/ip-management/applications/1/blocks"
    block = {"ip_address": ADDRESS, "reason": "test", "duration_seconds": 60}
    assert client.post(url, json=block).status_code == 400
    token = csrf(client.get("/settings"))
    assert client.post(url, json=block, headers={"X-CSRFToken": token}).status_code == 201

    def limited(scope, identity, limit, seconds):
        assert (scope, identity, limit, seconds) == ("block-check", 1, 120, 60)
        return 15

    monkeypatch.setattr("app.dashboard.routes.consume_limit", limited)
    response = status(client, key)
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "15"


def test_signed_but_incompatible_manifest_is_rejected(signed_model_directory):
    from app.ai.artifacts import signing_key, write_artifact

    artifact = signed_model_directory / "incompatible.joblib"
    write_artifact(artifact, {"schema_version": 1}, signing_key())
    assert load_model(artifact) is None
