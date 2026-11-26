import hashlib
import ipaddress
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from werkzeug.exceptions import RequestEntityTooLarge

from flask import Blueprint, abort, current_app, flash, jsonify, make_response, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app import csrf, db
from app.auth.forms import IntegrationForm
from app.dashboard.utils import format_tr, to_tr
from app.models import Application, LoginEvent
from app.security import consume_limit, organization_admin_required


dashboard_bp = Blueprint("dashboard", __name__, url_prefix="")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?")
EVENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def hash_api_key(api_key):
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def organization_applications():
    return Application.query.filter_by(organization_id=current_user.organization_id)


def dashboard_stats():
    app_ids = organization_applications().with_entities(Application.id).statement
    event_filter = LoginEvent.application_id.in_(app_ids)
    events = LoginEvent.query.filter(event_filter)
    total, successful, failed, unique_ips = events.with_entities(
        func.count(LoginEvent.id),
        func.count().filter(LoginEvent.success.is_(True)),
        func.count().filter(LoginEvent.success.is_(False)),
        func.count(func.distinct(LoginEvent.ip_address)),
    ).one()
    connected = organization_applications().filter(
        Application.is_active.is_(True), Application.last_event_at.isnot(None)
    ).count()

    hour = utc_now().replace(minute=0, second=0, microsecond=0)
    hours = [hour - timedelta(hours=offset) for offset in range(23, -1, -1)]
    hour_format = "%Y-%m-%d %H"
    bucket = func.strftime(hour_format, LoginEvent.timestamp)
    rows = events.filter(
        LoginEvent.timestamp >= hours[0], LoginEvent.timestamp < hour + timedelta(hours=1)
    ).with_entities(bucket, LoginEvent.success, func.count()).group_by(bucket, LoginEvent.success)
    counts = {(key, success): count for key, success, count in rows}
    return {
        "total": total, "successful": successful, "failed": failed,
        "failure_rate": round(failed / total * 100, 1) if total else 0.0,
        "unique_ips": unique_ips, "connected_apps": connected,
        "labels": [to_tr(start).strftime("%H:%M") + " TRT" for start in hours],
        "success_series": [counts.get((start.strftime(hour_format), True), 0) for start in hours],
        "failed_series": [counts.get((start.strftime(hour_format), False), 0) for start in hours],
        "recent": events.order_by(LoginEvent.timestamp.desc(), LoginEvent.id.desc()).limit(10).all(),
        "database_status": "Çevrimiçi",
        "ingestion_status": "Olay alındı" if connected else "Bağlantı bekleniyor",
    }


def public_api_endpoint():
    path = url_for("dashboard.receive_login_event")
    base = current_app.config["AUTHSHIELD_PUBLIC_API_URL"]
    if not base:
        return "http://127.0.0.1:5000" + path
    return base if base.endswith(path) else base + path


def integration_activity():
    return organization_applications().outerjoin(LoginEvent).add_columns(
        func.count(LoginEvent.id), func.max(LoginEvent.received_at)
    ).group_by(Application.id)


def connection_status(application, event_count, last_received, now):
    if not application.is_active:
        label, badge = "Entegrasyon devre dışı", "danger"
    elif not event_count:
        label, badge = "Bağlantı bekleniyor", "badge-warning"
    elif now - last_received >= timedelta(hours=24):
        label, badge = "Uzun süredir veri alınmadı", "badge-warning"
    else:
        label, badge = "Veri alınıyor", "success"

    return {
        "label": label,
        "badge": badge,
        "event_count": event_count,
        "last_received": format_tr(last_received),
    }


def render_integrations(form, created_key=None, key_application_id=None):
    now = utc_now()
    applications = [
        (application, connection_status(application, count, last_received, now))
        for application, count, last_received in integration_activity().order_by(
            Application.created_at.desc(), Application.id.desc()
        )
    ]
    response = make_response(render_template(
        "dashboard/integrations.html", form=form, applications=applications, created_key=created_key,
        key_application_id=key_application_id, api_endpoint=public_api_endpoint(),
    ))
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@dashboard_bp.get("/api/integrations/<int:application_id>/status")
@organization_admin_required
def integration_status(application_id):
    application, count, last_received = integration_activity().filter(
        Application.id == application_id
    ).first_or_404()
    response = jsonify(connection_status(application, count, last_received, utc_now()))
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.route("/")
@organization_admin_required
def overview():
    return render_template("dashboard/overview.html", stats=dashboard_stats())


@dashboard_bp.route("/events")
@organization_admin_required
def live_events():
    return render_template("dashboard/events.html")


@dashboard_bp.route("/integrations", methods=["GET", "POST"])
@organization_admin_required
def integrations():
    form = IntegrationForm()
    created_key = None
    key_application_id = None
    if form.validate_on_submit():
        domain = form.domain.data.strip()
        try:
            url = urlsplit(domain)
            valid_domain = url.scheme in ("http", "https") and url.hostname and url.username is None
        except ValueError:
            valid_domain = False
        if not valid_domain:
            flash("Web sitesi adresi http:// veya https:// ile başlamalıdır.", "danger")
        else:
            api_key = "authshield_" + secrets.token_urlsafe(32)
            application = Application(organization_id=current_user.organization_id, name=form.name.data.strip(), domain=domain, api_key_hash=hash_api_key(api_key), is_active=True)
            db.session.add(application)
            try:
                db.session.commit()
                created_key = api_key
                key_application_id = application.id
                flash("Web sitesi oluşturuldu. API anahtarını şimdi güvenli bir yere kaydedin.", "success")
            except SQLAlchemyError:
                db.session.rollback()
                flash("Uygulama oluşturulurken bir hata oluştu. Lütfen tekrar deneyin.", "danger")

    return render_integrations(form, created_key, key_application_id)


@dashboard_bp.route("/integrations/<int:application_id>/reissue", methods=["POST"])
@organization_admin_required
def reissue_api_key(application_id):
    application = organization_applications().filter_by(id=application_id).first_or_404()
    api_key = "authshield_" + secrets.token_urlsafe(32)
    application.api_key_hash = hash_api_key(api_key)
    application.is_active = True
    db.session.commit()
    flash("API anahtarı yenilendi. Yeni anahtarı güvenli saklayın.", "success")
    return render_integrations(IntegrationForm(formdata=None), api_key, application.id)


@dashboard_bp.route("/integrations/<int:application_id>/cancel", methods=["POST"])
@organization_admin_required
def cancel_application(application_id):
    application = organization_applications().filter_by(id=application_id).first_or_404()
    application.is_active = False
    db.session.commit()
    flash("API anahtarı ve uygulama iptal edildi.", "success")
    return redirect(url_for("dashboard.integrations"))


@dashboard_bp.route("/page/<page_name>")
@organization_admin_required
def coming_soon(page_name):
    titles = {"alarms": "Alarmlar", "reports": "Analiz ve Raporlar", "ip-management": "IP Yönetimi", "rules": "Tespit Kuralları", "ai-model": "Yapay Zekâ Modeli", "settings": "Sistem Ayarları"}
    if page_name not in titles:
        abort(404)
    return render_template("dashboard/coming_soon.html", title=titles[page_name])


@dashboard_bp.route("/api/events")
@organization_admin_required
def api_events():
    page = max(request.args.get("page", 1, type=int), 1)
    per_page = min(max(request.args.get("per_page", 20, type=int), 1), 100)
    search = request.args.get("search", "", type=str).strip()
    success_filter = request.args.get("success", "", type=str).strip().lower()

    query = LoginEvent.query.join(Application).filter(Application.organization_id == current_user.organization_id)
    if search:
        pattern = f"%{search}%"
        query = query.filter(db.or_(LoginEvent.username.ilike(pattern), LoginEvent.ip_address.ilike(pattern), Application.name.ilike(pattern)))
    if success_filter in ("success", "failed"):
        query = query.filter(LoginEvent.success.is_(success_filter == "success"))

    pagination = query.order_by(LoginEvent.timestamp.desc(), LoginEvent.id.desc()).paginate(page=page, per_page=per_page, error_out=False)
    events = [{"id": event.id, "timestamp": event.timestamp.replace(tzinfo=timezone.utc).isoformat(), "application": event.application.name, "event_id": event.event_id, "ip_address": event.ip_address, "username": event.username, "success": event.success} for event in pagination.items]
    return jsonify({"events": events, "page": pagination.page, "pages": pagination.pages, "total": pagination.total})


@dashboard_bp.route("/api/dashboard-stats")
@organization_admin_required
def api_stats():
    stats = dashboard_stats()
    stats["recent"] = [
        {"id": event.id, "timestamp": format_tr(event.timestamp), "ip_address": event.ip_address,
         "username": event.username, "success": event.success}
        for event in stats["recent"]
    ]
    return jsonify(stats)


@dashboard_bp.route("/api/v1/events/login", methods=["POST"])
@csrf.exempt
def receive_login_event():
    body_limit = 16 * 1024
    # Read at most one extra byte to detect an oversized stream without Content-Length.
    request.max_content_length = body_limit + 1
    if request.content_length is not None and request.content_length > body_limit:
        raise RequestEntityTooLarge()

    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        return jsonify({"error": "Geçersiz veya eksik Bearer API anahtarı."}), 401
    api_key = authorization[7:].strip()
    if not api_key or len(api_key) > 256:
        return jsonify({"error": "Geçersiz API anahtarı."}), 401

    key_hash = hash_api_key(api_key)
    application = Application.query.filter_by(api_key_hash=key_hash, is_active=True).first()
    if not application:
        return jsonify({"error": "Geçersiz veya iptal edilmiş API anahtarı."}), 401
    retry_after = consume_limit("ingestion", application.id, 60, 60)
    if retry_after is not None:
        return jsonify(error="İstek sınırı aşıldı."), 429, {"Retry-After": str(retry_after)}
    if not request.is_json:
        return jsonify({"error": "İçerik türü application/json olmalıdır."}), 400

    if len(request.get_data()) > body_limit:
        raise RequestEntityTooLarge()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Geçerli bir JSON nesnesi gönderilmelidir."}), 400
    required = {"username", "ip_address", "timestamp", "success"}
    if not required <= data.keys() <= required | {"event_id"}:
        return jsonify({"error": "Beklenen alanlar: username, ip_address, timestamp, success."}), 400

    event_id = data.get("event_id")
    if "event_id" in data and (not isinstance(event_id, str) or not EVENT_ID.fullmatch(event_id)):
        return jsonify(error="event_id geçersiz."), 400

    username = data["username"]
    ip_address = data["ip_address"]
    timestamp = data["timestamp"]
    success = data["success"]
    if not isinstance(username, str) or not 1 <= len(username.strip()) <= 80:
        return jsonify({"error": "username geçerli bir metin olmalıdır."}), 400
    if not isinstance(ip_address, str) or len(ip_address) > 45:
        return jsonify({"error": "ip_address geçerli bir metin olmalıdır."}), 400
    try:
        address = ipaddress.ip_address(ip_address)
        if "%" in ip_address:
            raise ValueError("Scoped IP")
        ip_address = str(address)
    except ValueError:
        return jsonify({"error": "Geçerli bir IP adresi gönderilmelidir."}), 400
    if not isinstance(success, bool):
        return jsonify({"error": "success boolean olmalıdır."}), 400
    if not isinstance(timestamp, str) or not TIMESTAMP.fullmatch(timestamp):
        return jsonify({"error": "timestamp ISO 8601 UTC metni olmalıdır."}), 400
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    except (OverflowError, ValueError):
        return jsonify({"error": "timestamp ISO 8601 formatında olmalıdır."}), 400

    if parsed > utc_now() + timedelta(minutes=5):
        return jsonify(error="timestamp en fazla 5 dakika ileride olabilir."), 400

    application_id = application.id
    event = LoginEvent(application_id=application_id, event_id=event_id, username=username.strip(),
                       ip_address=ip_address, timestamp=parsed, success=success)
    try:
        # Recheck authorization in the write transaction in case the key changed
        # while the request was being validated.
        accepted = db.session.execute(update(Application).where(
            Application.id == application_id, Application.api_key_hash == key_hash,
            Application.is_active.is_(True),
        ).values(last_event_at=utc_now()))
        if accepted.rowcount != 1:
            db.session.rollback()
            return jsonify(error="Geçersiz veya iptal edilmiş API anahtarı."), 401
        db.session.add(event)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        existing = LoginEvent.query.filter_by(application_id=application_id, event_id=event_id).first() if event_id else None
        if existing:
            if (existing.username, existing.ip_address, existing.timestamp, existing.success) == (
                username.strip(), ip_address, parsed, success
            ):
                return jsonify(id=existing.id, status="duplicate"), 200
            return jsonify(error="event_id farklı bir olay için kullanılmış."), 409
        return jsonify(error="Olay kaydedilirken bir hata oluştu."), 500
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify(error="Olay kaydedilirken bir hata oluştu."), 500
    return jsonify({"id": event.id, "status": "recorded"}), 201
