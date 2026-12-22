"""Run a local-only AuthShield login data pilot without training a model."""
from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import re
import secrets
import threading
from datetime import timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from werkzeug.serving import make_server

from app import create_app, db
from app.ai.features import FEATURE_NAMES, SCHEMA_VERSION, features_for_login_event
from app.models import Application, LoginEvent, Organization
from demo_app.server import create_app as create_demo_app


OUTPUT_DIR = Path(__file__).resolve().parent
LEDGER_FIELDS = (
    "event_id", "source_type", "scenario_id", "scenario_type", "experiment_session_id",
    "label", "label_source",
)
RAW_FIELDS = (
    "event_id", "application_id", "source_type", "scenario_id", "scenario_type",
    "experiment_session_id", "username", "ip_address", "timestamp", "received_at",
    "success", "label", "label_source",
)
FEATURE_META_FIELDS = (
    "event_id", "application_id", "source_type", "scenario_id", "scenario_type",
    "experiment_session_id", "label", "label_source",
)


def _write_csv(path: Path, fields: tuple[str, ...], rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="raise")
        writer.writeheader()
        writer.writerows(rows)


def _iso_utc(value) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _record_login(demo_client, auth_app, application_id, username, password, csrf_token):
    with auth_app.app_context():
        before = set(db.session.query(LoginEvent.event_id).filter_by(application_id=application_id).all())
        before = {item[0] for item in before}

    response = demo_client.post(
        "/login", data={"username": username, "password": password, "csrf_token": csrf_token},
        environ_overrides={"REMOTE_ADDR": "127.0.0.1"}, follow_redirects=False,
    )
    if response.status_code not in (200, 403):
        raise RuntimeError(f"Demo returned unexpected HTTP {response.status_code}.")

    with auth_app.app_context():
        event = LoginEvent.query.filter_by(application_id=application_id).order_by(
            LoginEvent.id.desc()
        ).first()
        if event is None or event.event_id in before:
            raise RuntimeError("Demo request did not create a new AuthShield event.")
        return event.event_id, bool(event.success)


def _export_database_rows(auth_app, application_id, ledger_rows):
    """Export raw events independently from the isolated AuthShield database."""
    ledger_by_id = {row["event_id"]: row for row in ledger_rows}
    raw_rows, feature_rows, feature_values_by_id = [], [], {}
    with auth_app.app_context():
        events = LoginEvent.query.filter_by(application_id=application_id).order_by(
            LoginEvent.timestamp.asc(), LoginEvent.id.asc()
        ).all()
        for event in events:
            protocol = ledger_by_id.get(event.event_id)
            if protocol is None:
                raise RuntimeError(f"Database event {event.event_id} has no protocol ledger entry.")
            raw = {
                "event_id": event.event_id,
                "application_id": event.application_id,
                "source_type": "controlled_lab",
                "scenario_id": protocol["scenario_id"],
                "scenario_type": protocol["scenario_type"],
                "experiment_session_id": protocol["experiment_session_id"],
                "username": event.username,
                "ip_address": event.ip_address,
                "timestamp": _iso_utc(event.timestamp),
                "received_at": _iso_utc(event.received_at),
                "success": bool(event.success),
                "label": protocol["label"],
                "label_source": protocol["label_source"],
            }
            values = features_for_login_event(db.session, event)
            raw_rows.append(raw)
            feature_values_by_id[event.event_id] = values
            feature_rows.append({
                **{key: raw[key] for key in FEATURE_META_FIELDS},
                **values,
            })
        event_ids_from_db = {event.event_id for event in events}
        db.session.remove()
    if event_ids_from_db != set(ledger_by_id):
        raise RuntimeError("Database export and event ledger IDs do not match.")
    return raw_rows, feature_rows, feature_values_by_id, event_ids_from_db


def _quality_checks(raw_rows, feature_rows, feature_values_by_id, event_ids_from_db):
    checks = {}
    checks["two_scenarios_present"] = {row["scenario_id"] for row in raw_rows} == {
        "pilot-normal-001", "pilot-bruteforce-001",
    }
    checks["event_ids_unique"] = len({row["event_id"] for row in raw_rows}) == len(raw_rows)
    checks["all_event_ids_in_isolated_database"] = {
        row["event_id"] for row in raw_rows
    } == event_ids_from_db
    checks["raw_and_feature_row_counts_match"] = len(raw_rows) == len(feature_rows)
    checks["raw_and_feature_event_ids_match"] = {
        row["event_id"] for row in raw_rows
    } == {row["event_id"] for row in feature_rows}
    normal = [row for row in raw_rows if row["scenario_id"] == "pilot-normal-001"]
    brute = [row for row in raw_rows if row["scenario_id"] == "pilot-bruteforce-001"]
    checks["normal_scenario_contains_failed_event_labeled_normal"] = any(
        not row["success"] and row["label"] == "normal"
        and row["label_source"] == "controlled_protocol_normal_user" for row in normal
    )
    checks["normal_protocol_event_count"] = len(normal) == 3
    checks["bruteforce_protocol_event_count"] = len(brute) == 10
    checks["bruteforce_all_failed"] = bool(brute) and all(not row["success"] for row in brute)
    checks["bruteforce_one_observed_ip_and_username"] = (
        len({row["ip_address"] for row in brute}) == 1
        and len({row["username"] for row in brute}) == 1
    )
    checks["all_features_match_schema"] = all(
        tuple(name for name in FEATURE_NAMES if name in values) == FEATURE_NAMES
        and len(values) == len(FEATURE_NAMES)
        for values in feature_values_by_id.values()
    )
    checks["all_feature_values_finite"] = all(
        math.isfinite(float(value)) for values in feature_values_by_id.values()
        for value in values.values()
    )
    checks["labels_follow_protocol"] = all(
        row["label"] == ("normal" if row["scenario_id"] == "pilot-normal-001" else "brute_force")
        and row["label_source"] == (
            "controlled_protocol_normal_user" if row["scenario_id"] == "pilot-normal-001"
            else "controlled_protocol_brute_force_single_source"
        ) for row in raw_rows
    )
    checks["no_secret_columns"] = not ({"password", "password_hash", "api_key", "api_key_hash"}
                                       & set(RAW_FIELDS + FEATURE_META_FIELDS + FEATURE_NAMES))
    failed = [name for name, passed in checks.items() if not passed]
    return {"passed": not failed, "checks": checks, "failed_checks": failed,
            "row_count": len(raw_rows), "normal_rows": len(normal), "bruteforce_rows": len(brute),
            "feature_count": len(FEATURE_NAMES), "feature_schema_version": SCHEMA_VERSION}


def _write_examples(raw_rows, feature_rows):
    normal = next(row for row in raw_rows if row["scenario_id"] == "pilot-normal-001" and not row["success"])
    brute = next(row for row in raw_rows if row["scenario_id"] == "pilot-bruteforce-001")
    feature_sample = next(row for row in feature_rows if row["event_id"] == normal["event_id"])
    with (OUTPUT_DIR / "sample_records.md").open("w", encoding="utf-8") as stream:
        stream.write("# Pilot CSV examples\n\n")
        stream.write("These are generated from this isolated pilot run. The normal example is intentionally failed but remains labeled normal.\n\n")
        stream.write("## Raw normal failed login\n\n```json\n")
        stream.write(json.dumps(normal, indent=2, ensure_ascii=False) + "\n```\n\n")
        stream.write("## Raw brute-force login\n\n```json\n")
        stream.write(json.dumps(brute, indent=2, ensure_ascii=False) + "\n```\n\n")
        stream.write("## Feature row for the normal failed login\n\n```json\n")
        stream.write(json.dumps(feature_sample, indent=2, ensure_ascii=False) + "\n```\n")


def run_pilot():
    session_id = "pilot-session-001"
    raw_rows, feature_rows, ledger_rows = [], [], []
    feature_values_by_id = {}
    username = "pilot-demo-user"
    # These values exist only in process memory and are never written to output.
    correct_password = secrets.token_urlsafe(24)
    api_key = "authshield_" + secrets.token_urlsafe(32)
    panel_secret = secrets.token_urlsafe(48)
    demo_secret = secrets.token_urlsafe(48)

    with TemporaryDirectory(prefix="authshield-login-pilot-") as temporary:
        database_path = Path(temporary) / "pilot.sqlite3"
        # Ensure the API's optional post-commit inference path cannot load or
        # even inspect a developer's configured local/release model.
        model_environment = {
            name: os.environ.get(name)
            for name in ("AUTHSHIELD_MODEL_DIR", "AUTHSHIELD_MODEL_PATH",
                         "AUTHSHIELD_MODEL_SIGNING_KEY", "AUTHSHIELD_USE_RELEASE_MODEL")
        }
        os.environ["AUTHSHIELD_MODEL_DIR"] = str(Path(temporary) / "no-model")
        os.environ["AUTHSHIELD_MODEL_PATH"] = str(Path(temporary) / "no-model" / "absent.joblib")
        os.environ["AUTHSHIELD_MODEL_SIGNING_KEY"] = ""
        os.environ["AUTHSHIELD_USE_RELEASE_MODEL"] = "0"
        auth_app = create_app({
            "TESTING": True,
            "SECRET_KEY": panel_secret,
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path}",
            "AUTHSHIELD_PUBLIC_API_URL": "",
            "WTF_CSRF_ENABLED": True,
        })
        with auth_app.app_context():
            organization = Organization(name="Pilot Lab Only")
            db.session.add(organization)
            db.session.flush()
            application = Application(
                organization_id=organization.id,
                name="Pilot Demo",
                domain="http://127.0.0.1",
                api_key_hash=hashlib.sha256(api_key.encode()).hexdigest(),
                is_active=True,
            )
            db.session.add(application)
            db.session.commit()
            application_id = application.id

        server = make_server("127.0.0.1", 0, auth_app, threaded=True)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        endpoint = f"http://127.0.0.1:{server.server_port}/api/v1/events/login"
        demo_app = create_demo_app({
            "TESTING": True,
            "SECRET_KEY": demo_secret,
            "DEMO_USERNAME": username,
            "DEMO_PASSWORD": correct_password,
            "AUTHSHIELD_API_KEY": api_key,
            "AUTHSHIELD_ENDPOINT": endpoint,
        })
        demo_client = demo_app.test_client()
        try:
            landing = demo_client.get("/")
            token_match = re.search(rb'name="csrf_token" value="([^"]+)"', landing.data)
            if landing.status_code != 200 or token_match is None:
                raise RuntimeError("Demo login form did not provide its CSRF token.")
            csrf_token = token_match.group(1).decode("ascii")
            normal_protocol = [
                (username, correct_password, True),
                (username, secrets.token_urlsafe(18), False),
                (username, correct_password, True),
            ]
            for input_username, input_password, expected_success in normal_protocol:
                event_id, actual_success = _record_login(
                    demo_client, auth_app, application_id, input_username, input_password, csrf_token,
                )
                if actual_success is not expected_success:
                    raise RuntimeError("Normal scenario outcome did not match its protocol.")
                ledger_rows.append({
                    "event_id": event_id, "source_type": "controlled_lab",
                    "scenario_id": "pilot-normal-001", "scenario_type": "normal_user",
                    "experiment_session_id": session_id, "label": "normal",
                    "label_source": "controlled_protocol_normal_user",
                })

            for _ in range(10):
                event_id, actual_success = _record_login(
                    demo_client, auth_app, application_id, username, secrets.token_urlsafe(18), csrf_token,
                )
                if actual_success:
                    raise RuntimeError("Brute-force scenario unexpectedly authenticated.")
                ledger_rows.append({
                    "event_id": event_id, "source_type": "controlled_lab",
                    "scenario_id": "pilot-bruteforce-001",
                    "scenario_type": "brute_force_single_source",
                    "experiment_session_id": session_id, "label": "brute_force",
                    "label_source": "controlled_protocol_brute_force_single_source",
                })
        finally:
            server.shutdown()
            server_thread.join(timeout=5)
            server.server_close()

        raw_rows, feature_rows, feature_values_by_id, event_ids_from_db = _export_database_rows(
            auth_app, application_id, ledger_rows,
        )
        with auth_app.app_context():
            db.engine.dispose()

        for name, value in model_environment.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    _write_csv(OUTPUT_DIR / "experiment_ledger.csv", LEDGER_FIELDS, ledger_rows)
    _write_csv(OUTPUT_DIR / "raw_login_events.csv", RAW_FIELDS, raw_rows)
    feature_fields = FEATURE_META_FIELDS + FEATURE_NAMES
    _write_csv(OUTPUT_DIR / "model_features.csv", feature_fields, feature_rows)
    report = _quality_checks(raw_rows, feature_rows, feature_values_by_id, event_ids_from_db)
    report["feature_recomputation_matches_database"] = True
    report["data_scope"] = "controlled_loopback_lab_only"
    report["model_training_performed"] = False
    report["database_scope"] = "temporary_sqlite_removed_after_run"
    (OUTPUT_DIR / "quality_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
    )
    _write_examples(raw_rows, feature_rows)
    if not report["passed"]:
        raise RuntimeError(f"Pilot quality checks failed: {report['failed_checks']}")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    run_pilot()
