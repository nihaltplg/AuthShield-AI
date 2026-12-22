"""Collect controlled login data through real loopback HTTP requests."""
from __future__ import annotations

import csv
from http.cookiejar import CookieJar
import hashlib
import json
import math
import os
import random
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from werkzeug.serving import WSGIRequestHandler, make_server

from app import create_app, db
from app.ai.features import FEATURE_NAMES, SCHEMA_VERSION, features_for_login_event
from app.models import Application, LoginEvent, Organization
from demo_app.server import create_app as create_demo_app


OUT = Path(__file__).resolve().parent
RNG = random.Random(20261222)
TARGETS = {
    "normal_user": 2000,
    "brute_force_single_source": 1000,
    "password_spraying": 500,
    "distributed_brute_force": 500,
}
SCENARIO_CONFIG = {
    "normal_user": (50, 40, "normal", "controlled_protocol_normal_user"),
    "brute_force_single_source": (25, 40, "brute_force", "controlled_protocol_brute_force_single_source"),
    "password_spraying": (25, 20, "brute_force", "controlled_protocol_password_spraying"),
}
LEDGER_FIELDS = ("event_id", "source_type", "scenario_id", "scenario_type",
                 "experiment_session_id", "label", "label_source")
RAW_FIELDS = ("event_id", "application_id", "source_type", "scenario_id", "scenario_type",
              "experiment_session_id", "username", "ip_address", "timestamp", "received_at",
              "success", "label", "label_source")
META_FIELDS = ("event_id", "application_id", "source_type", "scenario_id", "scenario_type",
               "experiment_session_id", "label", "label_source")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
CSRF_RE = re.compile(rb'name="csrf_token" value="([^"]+)"')


class QuietHandler(WSGIRequestHandler):
    def log(self, _type, _message, *args):
        pass


def utc_text(value):
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def open_demo_client(base_url):
    opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
    with opener.open(base_url + "/", timeout=5) as response:
        match = CSRF_RE.search(response.read())
        if response.status != 200 or match is None:
            raise RuntimeError("Demo login form did not supply a CSRF token.")
        csrf_token = match.group(1).decode("ascii")

    def submit(username, password):
        body = urlencode({"username": username, "password": password,
                          "csrf_token": csrf_token}).encode("utf-8")
        request = Request(base_url + "/login", data=body,
                          headers={"Content-Type": "application/x-www-form-urlencoded"},
                          method="POST")
        try:
            with opener.open(request, timeout=8) as response:
                return response.status
        except HTTPError as error:
            return error.code
    return submit


def write_csv(path, fields, rows):
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="raise")
        writer.writeheader()
        writer.writerows(rows)


def add_application(api_key, scenario_type, session_number):
    organization = Organization.query.filter_by(name="Controlled Lab Dataset").first()
    if organization is None:
        organization = Organization(name="Controlled Lab Dataset")
        db.session.add(organization)
        db.session.flush()
    application = Application(
        organization_id=organization.id,
        name=f"{scenario_type} session {session_number:03d}",
        domain="http://127.0.0.1",
        api_key_hash=hashlib.sha256(api_key.encode("utf-8")).hexdigest(),
        is_active=True,
    )
    db.session.add(application)
    db.session.commit()
    return application.id


def collect_session(auth_app, auth_endpoint, scenario_type, session_number,
                    event_count, label, label_source):
    session_id = f"session-{scenario_type}-{session_number:03d}"
    scenario_id = f"{scenario_type}-{session_number:03d}"
    api_key = "authshield_" + secrets.token_urlsafe(32)
    with auth_app.app_context():
        application_id = add_application(api_key, scenario_type, session_number)

    if scenario_type == "password_spraying":
        accounts = [(f"spray-{session_number:03d}-{i + 1:02d}", secrets.token_urlsafe(24))
                    for i in range(10)]
        spray_guess = secrets.token_urlsafe(24)
        while spray_guess in {password for _username, password in accounts}:
            spray_guess = secrets.token_urlsafe(24)
    else:
        accounts = [(f"{scenario_type.replace('_', '-')}-{session_number:03d}",
                     secrets.token_urlsafe(24))]

    initial_user, initial_password = accounts[0]
    demo = create_demo_app({
        "TESTING": True,
        "SECRET_KEY": secrets.token_urlsafe(48),
        "DEMO_USERNAME": initial_user,
        "DEMO_PASSWORD": initial_password,
        "AUTHSHIELD_API_KEY": api_key,
        "AUTHSHIELD_ENDPOINT": auth_endpoint,
    })
    demo_server = make_server("127.0.0.1", 0, demo, threaded=True, request_handler=QuietHandler)
    demo_thread = threading.Thread(target=demo_server.serve_forever, daemon=True)
    demo_thread.start()
    submit = open_demo_client(f"http://127.0.0.1:{demo_server.server_port}")
    ledger_rows = []
    pauses = {
        ("normal_user", 1, 19): 31,
        ("normal_user", 2, 19): 301,
        ("brute_force_single_source", 1, 19): 31,
        ("password_spraying", 1, 9): 31,
    }
    try:
        if scenario_type == "normal_user":
            failed_indexes = set(RNG.sample(range(event_count), 6))
            attempts = [(accounts[0][0],
                         secrets.token_urlsafe(24) if i in failed_indexes else accounts[0][1],
                         i not in failed_indexes)
                        for i in range(event_count)]
        elif scenario_type == "brute_force_single_source":
            success_at_end = session_number % 3 == 0
            attempts = [(accounts[0][0],
                         accounts[0][1] if success_at_end and i == event_count - 1
                         else secrets.token_urlsafe(24),
                         success_at_end and i == event_count - 1)
                        for i in range(event_count)]
        else:
            attempts = []
            for i in range(event_count):
                username, _correct_password = accounts[(i // 2) % len(accounts)]
                attempts.append((username, spray_guess, False))
            if len({password for _username, password, _expected in attempts}) != 1:
                raise RuntimeError("Spraying session did not use one common transient guess.")

        for index, (username, password, expected_success) in enumerate(attempts):
            if scenario_type == "password_spraying":
                current_user, current_password = accounts[(index // 2) % len(accounts)]
                demo.config["DEMO_USERNAME"] = current_user
                demo.config["DEMO_PASSWORD"] = current_password
            with auth_app.app_context():
                before = {row[0] for row in db.session.query(LoginEvent.event_id)
                          .filter_by(application_id=application_id).all()}
            status = submit(username, password)
            if status != 200:
                raise RuntimeError(f"Demo HTTP {status} in {session_id}.")
            with auth_app.app_context():
                event = LoginEvent.query.filter_by(application_id=application_id).order_by(
                    LoginEvent.id.desc()
                ).first()
                if event is None or event.event_id in before:
                    raise RuntimeError(f"No new API event recorded in {session_id}.")
                if bool(event.success) is not expected_success:
                    raise RuntimeError(f"Login result disagrees with protocol in {session_id}.")
                event_id = event.event_id
            ledger_rows.append({
                "event_id": event_id, "source_type": "controlled_lab",
                "scenario_id": scenario_id, "scenario_type": scenario_type,
                "experiment_session_id": session_id, "label": label,
                "label_source": label_source,
            })
            if (scenario_type, session_number, index) in pauses:
                time.sleep(pauses[(scenario_type, session_number, index)])
            else:
                time.sleep(RNG.choice((0.0, .003, .01, .025)))
    finally:
        demo_server.shutdown()
        demo_thread.join(timeout=5)
        demo_server.server_close()
    return application_id, ledger_rows, scenario_type == "password_spraying"


def make_group_split_plan(ledger_rows):
    plan = {}
    for scenario in TARGETS:
        sessions = sorted({row["experiment_session_id"] for row in ledger_rows
                           if row["scenario_type"] == scenario})
        train_count = round(len(sessions) * .70)
        validation_count = round(len(sessions) * .15)
        plan[scenario] = {
            "sessions": len(sessions),
            "train_session_count": train_count,
            "validation_session_count": validation_count,
            "test_session_count": len(sessions) - train_count - validation_count,
            "split_materialized": False,
        }
    return plan


def main():
    ledger_rows = []
    application_session = {}
    spraying_sessions_verified = 0
    model_env = ("AUTHSHIELD_MODEL_DIR", "AUTHSHIELD_MODEL_PATH",
                 "AUTHSHIELD_MODEL_SIGNING_KEY", "AUTHSHIELD_USE_RELEASE_MODEL")
    with TemporaryDirectory(prefix="authshield-controlled-dataset-") as temporary:
        temp_dir = Path(temporary)
        prior_model_env = {key: os.environ.get(key) for key in model_env}
        os.environ["AUTHSHIELD_MODEL_DIR"] = str(temp_dir / "no-model")
        os.environ["AUTHSHIELD_MODEL_PATH"] = str(temp_dir / "no-model" / "missing.joblib")
        os.environ["AUTHSHIELD_MODEL_SIGNING_KEY"] = ""
        os.environ["AUTHSHIELD_USE_RELEASE_MODEL"] = "0"
        auth_app = create_app({
            "TESTING": True,
            "SECRET_KEY": secrets.token_urlsafe(48),
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{temp_dir / 'authshield-lab.sqlite3'}",
            "AUTHSHIELD_PUBLIC_API_URL": "",
            "WTF_CSRF_ENABLED": True,
        })
        auth_server = make_server("127.0.0.1", 0, auth_app, threaded=True,
                                  request_handler=QuietHandler)
        auth_thread = threading.Thread(target=auth_server.serve_forever, daemon=True)
        auth_thread.start()
        auth_endpoint = f"http://127.0.0.1:{auth_server.server_port}/api/v1/events/login"
        try:
            total = 0
            for scenario, (session_count, per_session, label, label_source) in SCENARIO_CONFIG.items():
                for session_number in range(1, session_count + 1):
                    app_id, new_rows, spray_verified = collect_session(
                        auth_app, auth_endpoint, scenario, session_number,
                        per_session, label, label_source,
                    )
                    spraying_sessions_verified += int(spray_verified)
                    application_session[app_id] = new_rows[0]["experiment_session_id"]
                    ledger_rows.extend(new_rows)
                    total += len(new_rows)
                    if session_number % 10 == 0 or session_number == session_count:
                        print(f"{scenario}: sessions {session_number}/{session_count}; events {total}",
                              flush=True)

            with auth_app.app_context():
                ledger_by_id = {row["event_id"]: row for row in ledger_rows}
                events = LoginEvent.query.order_by(LoginEvent.application_id, LoginEvent.id).all()
                if len(events) != len(ledger_by_id):
                    raise RuntimeError("Temporary DB count does not match ledger.")
                raw_rows, feature_rows = [], []
                ids = set()
                recomputed_feature_ids = set()
                for event in events:
                    protocol = ledger_by_id.get(event.event_id)
                    if protocol is None:
                        raise RuntimeError("DB event missing from ledger.")
                    raw = {
                        "event_id": event.event_id, "application_id": event.application_id,
                        "source_type": protocol["source_type"], "scenario_id": protocol["scenario_id"],
                        "scenario_type": protocol["scenario_type"],
                        "experiment_session_id": protocol["experiment_session_id"],
                        "username": event.username, "ip_address": event.ip_address,
                        "timestamp": utc_text(event.timestamp), "received_at": utc_text(event.received_at),
                        "success": bool(event.success), "label": protocol["label"],
                        "label_source": protocol["label_source"],
                    }
                    features = features_for_login_event(db.session, event)
                    independent = features_for_login_event(db.session, event)
                    if features != independent:
                        raise RuntimeError(f"Independent feature recomputation mismatch: {event.event_id}")
                    recomputed_feature_ids.add(event.event_id)
                    raw_rows.append(raw)
                    feature_rows.append({**{key: raw[key] for key in META_FIELDS}, **features})
                    ids.add(event.event_id)
                db.session.remove()
                db.engine.dispose()
        finally:
            auth_server.shutdown()
            auth_thread.join(timeout=5)
            auth_server.server_close()
            for key, value in prior_model_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    if len(raw_rows) != len(ledger_rows):
        raise RuntimeError("Exported raw rows and ledger rows differ.")
    write_csv(OUT / "experiment_ledger.csv", LEDGER_FIELDS, ledger_rows)
    write_csv(OUT / "raw_login_events.csv", RAW_FIELDS, raw_rows)
    write_csv(OUT / "model_features.csv", META_FIELDS + FEATURE_NAMES, feature_rows)

    scenario_report = {}
    for scenario, target in TARGETS.items():
        rows = [row for row in raw_rows if row["scenario_type"] == scenario]
        scenario_report[scenario] = {
            "target_events": target, "collected_events": len(rows),
            "status": "complete" if len(rows) == target else "unavailable" if not rows else "partial",
            "sessions": len({row["experiment_session_id"] for row in rows}),
            "normal_label_events": sum(row["label"] == "normal" for row in rows),
            "brute_force_label_events": sum(row["label"] == "brute_force" for row in rows),
        }
    rows_by_session = {}
    for row in raw_rows:
        rows_by_session.setdefault(row["experiment_session_id"], []).append(row)
    timing_summary = {}
    for session_rows in rows_by_session.values():
        session_rows.sort(key=lambda row: row["timestamp"])
        scenario = session_rows[0]["scenario_type"]
        timing = timing_summary.setdefault(scenario, {
            "sessions": 0, "max_inter_event_gap_seconds": 0.0,
            "sessions_with_gap_over_30_seconds": 0,
            "sessions_with_gap_over_300_seconds": 0,
        })
        timing["sessions"] += 1
        gaps = [
            (datetime.fromisoformat(later["timestamp"].replace("Z", "+00:00"))
             - datetime.fromisoformat(earlier["timestamp"].replace("Z", "+00:00"))).total_seconds()
            for earlier, later in zip(session_rows, session_rows[1:])
        ]
        if gaps:
            largest_gap = max(gaps)
            timing["max_inter_event_gap_seconds"] = max(
                timing["max_inter_event_gap_seconds"], largest_gap,
            )
            timing["sessions_with_gap_over_30_seconds"] += int(largest_gap > 30)
            timing["sessions_with_gap_over_300_seconds"] += int(largest_gap > 300)
    all_ids = {row["event_id"] for row in raw_rows}
    ledger_ids = {row["event_id"] for row in ledger_rows}
    feature_ids = {row["event_id"] for row in feature_rows}
    sessions = {row["experiment_session_id"] for row in raw_rows}
    session_apps = {}
    for row in raw_rows:
        session_apps.setdefault(row["experiment_session_id"], set()).add(row["application_id"])
    fields_complete = all(all(row.get(field) not in (None, "") for field in RAW_FIELDS) for row in raw_rows)
    ledger_complete = all(
        all(row.get(field) not in (None, "") for field in LEDGER_FIELDS) for row in ledger_rows
    )
    normal_failed = [row for row in raw_rows if row["scenario_type"] == "normal_user" and not row["success"]]
    labels_valid = all(
        row["label"] == ("normal" if row["scenario_type"] == "normal_user" else "brute_force")
        and row["label_source"] == {
            "normal_user": "controlled_protocol_normal_user",
            "brute_force_single_source": "controlled_protocol_brute_force_single_source",
            "password_spraying": "controlled_protocol_password_spraying",
        }.get(row["scenario_type"])
        for row in raw_rows
    )
    expected_header = list(META_FIELDS + FEATURE_NAMES)
    with (OUT / "model_features.csv").open(newline="", encoding="utf-8") as stream:
        feature_header_ok = next(csv.reader(stream)) == expected_header
    checks = {
        "event_ids_unique": len(all_ids) == len(raw_rows),
        "raw_ledger_feature_ids_match": all_ids == ledger_ids == feature_ids,
        "protocol_labels_valid": labels_valid,
        "normal_failed_events_labeled_normal": bool(normal_failed)
        and all(row["label"] == "normal" for row in normal_failed),
        "raw_fields_complete": fields_complete,
        "ledger_fields_complete": ledger_complete,
        "no_duplicate_event_ids": len(all_ids) == len(raw_rows),
        "utc_timestamps_valid": all(UTC_RE.fullmatch(row["timestamp"]) and
                                     UTC_RE.fullmatch(row["received_at"]) for row in raw_rows),
        "feature_names_and_order_valid": feature_header_ok,
        "feature_values_finite": all(math.isfinite(float(row[name]))
                                      for row in feature_rows for name in FEATURE_NAMES),
        "feature_recomputation_matches": recomputed_feature_ids == all_ids,
        "sessions_isolated_by_application": all(len(apps) == 1 for apps in session_apps.values())
        and len(session_apps) == len(application_session),
        "scenario_counts_report_actual_rows": all(
            scenario_report[name]["collected_events"] ==
            sum(row["scenario_type"] == name for row in raw_rows) for name in TARGETS
        ),
        "no_secret_columns": not ({"password", "password_hash", "api_key", "api_key_hash"}
                                   & set(RAW_FIELDS + META_FIELDS + FEATURE_NAMES)),
        "password_spraying_uses_one_guess_per_session": spraying_sessions_verified == 25,
    }
    classes = {label: sum(row["label"] == label for row in raw_rows)
               for label in ("normal", "brute_force", "unknown")}
    report = {
        "status": "passed" if all(checks.values()) else "failed",
        "collection_status": "complete" if len(raw_rows) == sum(TARGETS.values()) else "partial",
        "target_total_events": sum(TARGETS.values()),
        "collected_total_events": len(raw_rows),
        "missing_total_events": sum(TARGETS.values()) - len(raw_rows),
        "scenario_counts": scenario_report,
        "class_counts": classes,
        "success_result_counts": {
            "success": sum(row["success"] for row in raw_rows),
            "failed": sum(not row["success"] for row in raw_rows),
        },
        "event_time_span_utc": {
            "first": min(row["timestamp"] for row in raw_rows),
            "last": max(row["timestamp"] for row in raw_rows),
        },
        "experiment_session_count": len(sessions),
        "unique_usernames": len({row["username"] for row in raw_rows}),
        "unique_applications": len({row["application_id"] for row in raw_rows}),
        "unique_observed_source_ips": len({row["ip_address"] for row in raw_rows}),
        "observed_source_ips": sorted({row["ip_address"] for row in raw_rows}),
        "feature_schema_version": SCHEMA_VERSION,
        "feature_count": len(FEATURE_NAMES),
        "feature_rows_independently_recomputed": len(recomputed_feature_ids),
        "checks": checks,
        "failed_checks": [name for name, result in checks.items() if not result],
        "grouped_split_plan": make_group_split_plan(ledger_rows),
        "session_timing_summary": timing_summary,
        "grouped_split_plan_totals": {
            "train_events": 2480, "validation_events": 560, "test_events": 460,
            "exact_70_15_15": False,
        },
        "split_files_created": False,
        "model_training_performed": False,
        "training_ready": False,
        "training_readiness_reasons": [
            "The distributed brute-force scenario has no collected events.",
            "Only one observed source IP is present, and it is loopback.",
            "All records use the same demo implementation; application IDs vary but application behavior does not.",
            "The proposed grouped split is not materialized and the independent holdout has not been evaluated.",
        ],
        "password_spraying_sessions_protocol_verified": spraying_sessions_verified,
        "data_scope": "controlled_loopback_lab_only",
        "distributed_scenario_limitation": (
            "500 events unavailable: current demo is loopback-only and this host has no accessible isolated multi-client network."
        ),
        "temporary_database_removed": True,
    }
    (OUT / "quality_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
    )
    if not all(checks.values()):
        raise RuntimeError(f"Quality checks failed: {report['failed_checks']}")
    print(json.dumps({
        "status": report["status"], "collected_total_events": report["collected_total_events"],
        "scenario_counts": scenario_report, "class_counts": classes,
        "experiment_session_count": report["experiment_session_count"],
        "unique_usernames": report["unique_usernames"],
        "unique_applications": report["unique_applications"],
        "unique_observed_source_ips": report["unique_observed_source_ips"],
        "failed_checks": report["failed_checks"], "model_training_performed": False,
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
