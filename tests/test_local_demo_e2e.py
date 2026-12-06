"""Loopback-only integration test using synthetic accounts and a separate database."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import re
import secrets
import shlex
from threading import Thread
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from werkzeug.serving import WSGIRequestHandler, make_server

from app import create_app
from demo_app.server import create_app as create_demo


class QuietHandler(WSGIRequestHandler):
    def log(self, *_args):
        pass


@contextmanager
def serve(app, port):
    server = make_server("127.0.0.1", port, app, threaded=True, request_handler=QuietHandler)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        worker.join(timeout=5)
        server.server_close()


class Browser:
    def __init__(self, base, cookies=None):
        self.base = base
        self.cookies = cookies if cookies is not None else CookieJar()
        self.http = build_opener(ProxyHandler({}), HTTPCookieProcessor(self.cookies))

    def request(self, path, *, method=None, form=None, body=None, key=None, csrf=None):
        headers = {}
        data = None
        if form is not None:
            data = urlencode(form).encode()
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        if key:
            headers["Authorization"] = f"Bearer {key}"
        if csrf:
            headers["X-CSRFToken"] = csrf
        request = Request(self.base + path, method=method, data=data, headers=headers)
        try:
            response = self.http.open(request, timeout=40)
        except HTTPError as error:
            response = error
        with response:
            content = response.read().decode()
            return response.status, json.loads(content) if response.headers.get_content_type() == "application/json" else content

    def token(self, path):
        code, page = self.request(path)
        assert code == 200
        return re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page)[1]

    def submit(self, path, **values):
        return self.request(path, form={"csrf_token": self.token(path), **values})


def create_tenant(base, label, password):
    browser = Browser(base)
    assert browser.submit("/register", company_name=label + " Company", full_name="Synthetic Operator",
                          email=f"{label}@example.com", username=label, password=password,
                          confirm_password=password)[0] == 200
    assert browser.submit("/login", username=label, password=password)[0] == 200
    code, page = browser.submit("/integrations", name=label + " Application", domain="http://localhost")
    assert code == 200
    return browser, re.search(r'<code[^>]*>(authshield_[A-Za-z0-9_-]+)</code>', page)[1]


def assert_pages(browser, username, model_expected):
    labels = {
        "/": ("metricTotal", "loginChart", "Veri alınıyor"),
        "/events": ("eventsBody", "eventSearch"),
        "/integrations": ("data-event-count", "Veri alınıyor"),
        "/alerts": (username, "risk", "Alarm kayıtları"),
        "/reports": ("Günlük girişler", "En çok hedef alınan kullanıcılar"),
        "/ip-management": ("Aktif geçici karar", "Geçici engel kararları"),
        "/rules": ("30 saniye", "5 dakika"),
        "/ai-model": ("Random Forest", "Model girdileri"),
        "/settings": ("Hesap ve şirket", "Parola değiştir"),
    }
    for path, expected in labels.items():
        status, page = browser.request(path)
        assert status == 200, path
        assert all(label in page for label in expected), path
        if path == "/ai-model" and model_expected:
            assert "xai-fill global" in page
            assert "model olasılığı" in page
            assert "hibrit risk puanı" in page
            assert "Yanlış pozitif oranı" in page


def test_demo_loopback_scenarios(tmp_path, monkeypatch):
    model_expected = "AUTHSHIELD_E2E_SIGNED_MODEL" in os.environ
    output = os.getenv("AUTHSHIELD_E2E_OUTPUT")
    directory = Path(output) if output else tmp_path
    database = directory / "demo-e2e.sqlite3"
    assert not database.exists()
    config = {
        "TESTING": True, "SECRET_KEY": secrets.token_hex(32),
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database}",
        "AUTHSHIELD_PUBLIC_API_URL": "",
    }
    if model_expected:
        from app.ai.predict import model_is_available

        assert model_is_available()
    else:
        monkeypatch.delenv("AUTHSHIELD_MODEL_SIGNING_KEY", raising=False)
    panel = create_app(config)
    clock_offset = timedelta()
    monkeypatch.setattr("app.dashboard.routes.utc_now", lambda:
                        datetime.now(timezone.utc).replace(tzinfo=None) + clock_offset)
    password = secrets.token_urlsafe(24)

    with serve(panel, int(os.getenv("AUTHSHIELD_E2E_PORT", "0"))) as auth_url:
        first, key = create_tenant(auth_url, "synthetic-one", password)
        second, other_key = create_tenant(auth_url, "synthetic-two", password)
        endpoint = auth_url + "/api/v1/events/login"
        demo_secret = secrets.token_hex(32)
        demo = create_demo({
            "TESTING": True, "SECRET_KEY": demo_secret, "DEMO_USERNAME": "demo-local",
            "DEMO_PASSWORD": password, "AUTHSHIELD_API_KEY": key, "AUTHSHIELD_ENDPOINT": endpoint,
        })
        with serve(demo, int(os.getenv("AUTHSHIELD_E2E_DEMO_PORT", "0"))) as demo_url:
            client = Browser(demo_url, first.cookies)
            panel_token = first.token("/settings")
            second_token = second.token("/settings")

            def demo_login(value=password):
                token = client.token("/")
                return client.request("/login", form={"csrf_token": token, "username": "demo-local", "password": value})

            def check(ip, credential=key):
                return first.request("/api/v1/ip-blocks/check", key=credential, body={"ip_address": ip})

            def events(browser=first):
                return browser.request("/api/events?per_page=100")[1]["events"]

            def ingest(index, ip, username):
                payload = {"event_id": f"synthetic-{index}", "ip_address": ip, "username": username,
                           "timestamp": datetime.now(timezone.utc).isoformat(), "success": False}
                status, result = first.request("/api/v1/events/login", key=key, body=payload)
                assert status == 201
                return result["id"]

            assert "Demo girişi başarılı" in demo_login()[1]
            assert {cookie.name for cookie in first.cookies} == {"authshield_session", "authshield_demo_session"}
            assert first.request("/api/dashboard-stats")[0] == 200
            assert len(events()) == 1 and events()[0]["success"]
            assert "Henüz alarm kaydı bulunmuyor" in first.request("/alerts")[1]

            for _ in range(3):
                assert "Demo girişi başarısız" in demo_login("deliberately-invalid")[1]
            assert sum(not row["success"] for row in events()) == 3
            assert check("127.0.0.1")[1]["blocked"] is False
            assert "Henüz alarm kaydı bulunmuyor" in first.request("/alerts")[1]

            for index in range(16):
                ingest(index, "8.8.8.8", "targeted-account")
            assert "targeted-account" in first.request("/alerts")[1]
            for index in range(32, 48):
                ingest(index, "9.9.9.9", f"opt-out-target-{index % 7}")
            assert check("8.8.8.8")[1]["blocked"] is False
            assert check("9.9.9.9")[1]["blocked"] is False

            application = "/api/ip-management/applications/1"
            assert first.request(application + "/policy", method="PUT", csrf=panel_token,
                                 body={"enabled": True, "duration_seconds": 120})[0] == 200
            for index in range(16, 32):
                ingest(index, "1.1.1.1", f"synthetic-target-{index % 7}")
            assert check("1.1.1.1")[1]["blocked"] is True
            assert check("1.1.1.1", other_key)[1]["blocked"] is False
            alerts = first.request("/alerts")[1]
            assert "Birden fazla kullanıcıya parola denemesi" in alerts
            assert "/100" in alerts
            if model_expected:
                assert "Model olasılığı (brute force)" in alerts

            local = {"ip_address": "127.0.0.1", "reason": "Synthetic demo check", "duration_seconds": 60}
            code, block = first.request(application + "/blocks", csrf=panel_token, body=local)
            assert code == 201
            assert demo_login()[0] == 403
            assert len(events()) == 52
            revoke = f"/api/ip-management/blocks/{block['id']}"
            assert second.request(revoke, method="DELETE", csrf=second_token)[0] == 404
            assert first.request(revoke, method="DELETE", csrf=panel_token)[0] == 200
            assert "Demo girişi başarılı" in demo_login()[1]
            assert first.request(application + "/blocks", csrf=panel_token, body=local)[0] == 201
            assert demo_login()[0] == 403
            clock_offset = timedelta(seconds=61)
            assert check("127.0.0.1")[1]["blocked"] is False
            assert "Demo girişi başarılı" in demo_login()[1]
            clock_offset = timedelta()
            ingest(99, "1.1.1.1", "synthetic-target-3")

            assert events(second) == []
            assert "targeted-account" not in second.request("/alerts")[1]
            assert key not in second.request("/integrations")[1]
            assert "Synthetic demo check" not in second.request("/ip-management")[1]
            assert second.request("/api/integrations/1/status")[0] == 404
            assert_pages(first, "synthetic-target-3", model_expected)

    # The AuthShield listener is closed. The same local demo configuration must still authenticate.
    with serve(demo, int(os.getenv("AUTHSHIELD_E2E_DEMO_PORT", "0"))) as demo_url:
        client = Browser(demo_url)
        code, page = demo_login()
        assert code == 200
        assert "Demo girişi başarılı" in page and "Engel durumu doğrulanamadı" in page

    if output:
        settings = {
            "DATABASE_URL": f"sqlite:///{database}",
            "AUTHSHIELD_API_KEY": key,
            "AUTHSHIELD_ENDPOINT": endpoint,
            "DEMO_USERNAME": "demo-local",
            "DEMO_PASSWORD": password,
            "DEMO_SECRET_KEY": demo_secret,
        }
        env_file = Path(".env.team-demo")
        with os.fdopen(os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            stream.write("".join(f"{name}={shlex.quote(value)}\n" for name, value in settings.items()))
