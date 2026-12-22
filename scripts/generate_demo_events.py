#!/usr/bin/env python3
"""Send controlled login attempts through the local demo and report DB evidence."""
import http.cookiejar
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT / ".env.team-local-demo"
BASE = "http://127.0.0.1:5002"
DB = ROOT / "instance" / "authshield.db"
DELAY = 1.1  # stay below AuthShield's 60 requests/minute ingestion limit


def load_env(path):
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key] = value.strip().strip("'\"")
    return values


def response(opener, request):
    try:
        with opener.open(request, timeout=8) as result:
            return result.status, result.read().decode("utf-8", "replace")
    except HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def snapshot(application_id):
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as connection:
        events = connection.execute("select count(*) from login_events where application_id=?", (application_id,)).fetchone()[0]
        alerts = connection.execute("select count(*) from alerts where application_id=?", (application_id,)).fetchone()[0]
        return events, alerts


def main():
    if not ENV_FILE.is_file():
        raise SystemExit("Missing .env.team-local-demo.")
    config = load_env(ENV_FILE)
    username, password = config.get("DEMO_USERNAME"), config.get("DEMO_PASSWORD")
    if not username or not password:
        raise SystemExit("Demo username/password are missing from local configuration.")
    endpoint = config.get("AUTHSHIELD_ENDPOINT", "")
    if endpoint != "http://127.0.0.1:5001/api/v1/events/login":
        raise SystemExit("Configured AuthShield endpoint is not the expected local endpoint.")

    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as connection:
        row = connection.execute("select id from applications where name='Demo-Company' and is_active=1").fetchone()
    if not row:
        raise SystemExit("Active Demo-Company integration was not found.")
    application_id = row[0]
    before_events, before_alerts = snapshot(application_id)

    scenarios = []
    scenarios += [("normal-success", username, password, True)] * 10
    scenarios += [("normal-failure", username, "invalid-" + str(i), False) for i in range(10)]
    scenarios += [("single-user-bruteforce", "target-account", "wrong-" + str(i), False) for i in range(30)]
    scenarios += [("username-spray", f"spray-{i:02d}", "wrong-password", False) for i in range(20)]
    scenarios += [("mixed", username if i % 2 == 0 else f"mixed-{i}", password if i % 2 == 0 else "bad-password", i % 2 == 0) for i in range(20)]

    opener = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
    status, page = response(opener, Request(BASE + "/", headers={"Host": "127.0.0.1:5002"}))
    if status != 200:
        raise SystemExit(f"Demo is not available (HTTP {status}).")
    token_match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page)
    if not token_match:
        raise SystemExit("Could not obtain the demo CSRF token.")
    csrf = token_match.group(1)
    sent = successes = failures = delivery_errors = 0
    for index, (label, user, secret, expected_success) in enumerate(scenarios, 1):
        body = urlencode({"username": user, "password": secret, "csrf_token": csrf}).encode()
        code, html = response(opener, Request(BASE + "/login", data=body,
            headers={"Host": "127.0.0.1:5002", "Content-Type": "application/x-www-form-urlencoded"}))
        sent += 1
        successes += int(expected_success)
        failures += int(not expected_success)
        if code != 200 or "AuthShield olayı kaydetti." not in html:
            delivery_errors += 1
        if index < len(scenarios):
            time.sleep(DELAY)

    after_events, after_alerts = snapshot(application_id)
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as connection:
        kinds = connection.execute("select rule_key, severity, count(*) from alerts where application_id=? group by rule_key,severity", (application_id,)).fetchall()
    print(f"Requests sent: {sent}; expected successful logins: {successes}; expected failed logins: {failures}")
    print(f"AuthShield DB event increase: {after_events - before_events} / {sent}")
    print(f"AuthShield DB alert increase: {after_alerts - before_alerts}")
    print(f"Current alert types/severity/count: {kinds}")
    print(f"Transfer/HTTP errors: {delivery_errors}")
    if after_events - before_events != sent:
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("Interrupted; existing database records were left intact.")
        sys.exit(130)
