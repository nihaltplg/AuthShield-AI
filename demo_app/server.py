"""A small local login demo that reports authentication results to AuthShield."""
from datetime import datetime, timezone
import hmac
import ipaddress
import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from dotenv import load_dotenv
from flask import Flask, abort, flash, render_template, request
from flask_wtf.csrf import CSRFProtect


load_dotenv()

DEFAULT_ENDPOINT = "http://127.0.0.1:5001/api/v1/events/login"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _local_authshield_endpoint(value):
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
            return False
        if parsed.path != "/api/v1/events/login" or parsed.query or parsed.fragment:
            return False
        hostname = parsed.hostname
        if hostname == "localhost":
            return True
        return ipaddress.ip_address(hostname).is_loopback
    except (AttributeError, ValueError):
        return False


def _send_event(endpoint, api_key, username, ip_address, success):
    payload = {
        "username": username,
        "ip_address": ip_address,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "success": success,
        "event_id": str(uuid4()),
    }
    request_object = Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with build_opener(ProxyHandler({}), _NoRedirect()).open(request_object, timeout=4) as response:
            if response.status in (200, 201):
                return True, "AuthShield olayı kaydetti."
            return False, f"AuthShield HTTP {response.status} yanıtı verdi."
    except HTTPError as error:
        return False, f"AuthShield HTTP {error.code} yanıtı verdi."
    except (URLError, TimeoutError, OSError):
        return False, "AuthShield'a ulaşılamadı; giriş sonucu demo içinde gösteriliyor."


def _block_decision(endpoint, api_key, client_ip):
    parsed = urlsplit(endpoint)
    check_url = urlunsplit((parsed.scheme, parsed.netloc, "/api/v1/ip-blocks/check", "", ""))
    check = Request(check_url, data=json.dumps({"ip_address": client_ip}).encode(),
                    headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                    method="POST")
    try:
        with build_opener(ProxyHandler({}), _NoRedirect()).open(check, timeout=1) as response:
            if response.status != 200:
                return None
            data = json.loads(response.read(1024))
            if isinstance(data, dict) and type(data.get("blocked")) is bool:
                if not data["blocked"]:
                    return False
                expires_at = datetime.fromisoformat(data["expires_at"])
                return expires_at > datetime.now(timezone.utc)
    except (URLError, ValueError, TypeError, KeyError, OSError):
        pass
    return None


def create_app(config=None):
    app = Flask(__name__, template_folder="templates")
    app.config.from_mapping(
        TRUSTED_HOSTS=["localhost", "127.0.0.1", "[::1]"],
        SECRET_KEY=os.getenv("DEMO_SECRET_KEY") or os.urandom(32),
        SESSION_COOKIE_NAME="authshield_demo_session",
        DEMO_USERNAME=os.getenv("DEMO_USERNAME", ""),
        DEMO_PASSWORD=os.getenv("DEMO_PASSWORD", ""),
        AUTHSHIELD_API_KEY=os.getenv("AUTHSHIELD_API_KEY", ""),
        AUTHSHIELD_ENDPOINT=os.getenv("AUTHSHIELD_ENDPOINT", DEFAULT_ENDPOINT),
    )
    if config:
        app.config.update(config)
    CSRFProtect(app)

    @app.before_request
    def require_local_client():
        try:
            local = ipaddress.ip_address(request.remote_addr or "").is_loopback
        except ValueError:
            local = False
        if not local:
            abort(403)

    @app.get("/")
    def index():
        return render_template("login.html")

    @app.post("/login")
    def login():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        configured_username = app.config["DEMO_USERNAME"]
        configured_password = app.config["DEMO_PASSWORD"]
        configured_key = app.config["AUTHSHIELD_API_KEY"]
        endpoint = app.config["AUTHSHIELD_ENDPOINT"]

        if not _local_authshield_endpoint(endpoint):
            flash("AuthShield endpoint yalnızca localhost adresi olabilir.", "danger")
            return render_template("login.html"), 400
        if not configured_username or not configured_password or not configured_key:
            flash("DEMO_USERNAME, DEMO_PASSWORD ve AUTHSHIELD_API_KEY ortam değişkenlerini ayarlayın.", "danger")
            return render_template("login.html"), 503

        client_ip = request.remote_addr
        decision = _block_decision(endpoint, configured_key, client_ip)
        if decision is True:
            flash("Bu IP adresi için geçici giriş engeli uygulanıyor.", "warning")
            return render_template("login.html"), 403
        if decision is None:
            flash("Engel durumu doğrulanamadı. Demo kendi giriş denetimini kullanıyor.", "warning")

        valid_username = hmac.compare_digest(username.encode(), configured_username.encode())
        valid_password = hmac.compare_digest(password.encode(), configured_password.encode())
        authenticated = valid_username and valid_password
        delivered, delivery_message = _send_event(
            endpoint, configured_key, username or "(empty)", client_ip, authenticated,
        )

        if authenticated:
            flash("Demo girişi başarılı. " + delivery_message, "success" if delivered else "warning")
        else:
            flash("Demo girişi başarısız. " + delivery_message, "danger" if delivered else "warning")
        return render_template("login.html"), 200

    return app
