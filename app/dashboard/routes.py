import hashlib
import ipaddress
import csv
import io
import re
import secrets
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlsplit

from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import generate_password_hash

from flask import session, Blueprint, abort, current_app, flash, jsonify, make_response, redirect, render_template, request, url_for
from flask_login import current_user, fresh_login_required, logout_user
from sqlalchemy import case, func, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app import csrf, db
from app.ai.detection import detect_ml_brute_force
from app.ai.explain import FEATURE_LABELS, global_shap_summary
from app.ai.evaluate import evaluate_model
from app.ai.features import FEATURE_NAMES, features_for_login_event
from app.ai.predict import model_is_available, model_metadata, predict_event
from app.auth.forms import IntegrationForm, PasswordChangeForm, ProfileSettingsForm
from app.detection.brute_force import RULES, detect_brute_force
from app.detection.blocks import (
    DEFAULT_BLOCK_SECONDS, MIN_BLOCK_SECONDS, MAX_BLOCK_SECONDS, canonical_ip,
    decide_block, effective_blocks, maybe_auto_block,
)
from app.dashboard.utils import ISTANBUL, format_tr, to_tr
from app.models import Alert, AlertStatusChange, Application, BlockPolicy, LoginEvent, ManagedIP, TemporaryBlock
from app.models import User
from app.security import consume_limit, organization_admin_required


dashboard_bp = Blueprint("dashboard", __name__, url_prefix="")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?")
CSV_ROW_LIMIT = 50_000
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
    latest_receipts = organization_applications().join(LoginEvent).filter(
        Application.is_active.is_(True)
    ).with_entities(func.max(LoginEvent.received_at).label("last_received")).group_by(Application.id).subquery()
    connected, last_received = db.session.execute(db.select(
        func.count().filter(latest_receipts.c.last_received > utc_now() - timedelta(hours=24)),
        func.max(latest_receipts.c.last_received),
    )).one()

    hour = utc_now().replace(minute=0, second=0, microsecond=0)
    hours = [hour - timedelta(hours=offset) for offset in range(23, -1, -1)]
    hour_format = "%Y-%m-%d %H"
    bucket = func.strftime(hour_format, LoginEvent.timestamp)
    rows = events.filter(
        LoginEvent.timestamp >= hours[0], LoginEvent.timestamp < hour + timedelta(hours=1)
    ).with_entities(bucket, LoginEvent.success, func.count()).group_by(bucket, LoginEvent.success)
    counts = {(key, success): count for key, success, count in rows}
    success_series = [counts.get((start.strftime(hour_format), True), 0) for start in hours]
    failed_series = [counts.get((start.strftime(hour_format), False), 0) for start in hours]
    return {
        "total": total, "successful": successful, "failed": failed,
        "failure_rate": round(failed / total * 100, 1) if total else 0.0,
        "unique_ips": unique_ips, "connected_apps": connected,
        "labels": [to_tr(start).strftime("%H:%M") + " TRT" for start in hours],
        "success_series": success_series,
        "failed_series": failed_series,
        "has_chart_data": any(success_series) or any(failed_series),
        "has_success_data": any(success_series),
        "has_failed_data": any(failed_series),
        "recent": events.order_by(LoginEvent.timestamp.desc(), LoginEvent.id.desc()).limit(10).all(),
        "database_status": "Çevrimiçi",
        "ingestion_status": (
            "Veri alınıyor" if connected else
            "Son 24 saatte olay alınmadı" if last_received else "Bağlantı bekleniyor"
        ),
        "rule_status": "Etkin" if RULES else "Kural yok",
        "model_status": "Hazır" if model_is_available() else "Model bulunamadı",
    }


def public_api_endpoint():
    path = url_for("dashboard.receive_login_event")
    base = current_app.config["AUTHSHIELD_PUBLIC_API_URL"]
    if base:
        return base if base.endswith(path) else base + path
    # Flask builds an absolute URL from the configured authority, never an arbitrary Host.
    if current_app.config["SERVER_NAME"]:
        return url_for("dashboard.receive_login_event", _external=True)
    return path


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


def organization_alerts_query():
    return Alert.query.join(Application, Alert.application_id == Application.id).filter(
        Alert.organization_id == current_user.organization_id,
        Application.organization_id == current_user.organization_id,
    )


@dashboard_bp.context_processor
def alert_navigation():
    def unresolved_count():
        return organization_alerts_query().filter(Alert.status != "resolved").count()
    return {"unresolved_count": unresolved_count}


def alert_counts(query):
    return dict(query.with_entities(
        func.count(Alert.id).label("total"),
        func.count().filter(Alert.status != "resolved").label("unresolved"),
        func.count().filter(Alert.severity == "critical").label("critical"),
        func.count().filter(Alert.status == "investigating").label("investigating"),
        func.count().filter(Alert.status == "resolved").label("resolved"),
    ).one()._mapping)


@dashboard_bp.get("/api/alerts/summary")
@organization_admin_required
def alert_summary():
    response = jsonify(alert_counts(organization_alerts_query()))
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.get("/alerts")
@organization_admin_required
def alerts():
    page = max(request.args.get("page", 1, type=int), 1)
    query = organization_alerts_query()
    summary = alert_counts(query)
    filters = {key: request.args.get(key, "").strip() for key in ("search", "severity", "status")}
    if filters["search"]:
        term = filters["search"][:160]
        query = query.filter(db.or_(
            Alert.source_ip.icontains(term, autoescape=True),
            Alert.username.icontains(term, autoescape=True),
        ))
    if filters["severity"] in ("critical", "high", "medium", "low"):
        query = query.filter(Alert.severity == filters["severity"])
    if filters["status"] in ("open", "investigating", "resolved"):
        query = query.filter(Alert.status == filters["status"])
    pagination = query.order_by(Alert.last_event_at.desc(), Alert.last_event_id.desc(), Alert.id.desc()).paginate(
        page=page, per_page=25, error_out=False
    )
    audit = {}
    latest_audit = db.select(func.max(AlertStatusChange.id)).where(
        AlertStatusChange.alert_id.in_([alert.id for alert in pagination.items])
    ).group_by(AlertStatusChange.alert_id)
    audit_rows = db.session.query(AlertStatusChange, User.username).outerjoin(
        User, db.and_(User.id == AlertStatusChange.administrator_id, User.organization_id == current_user.organization_id)
    ).filter(AlertStatusChange.id.in_(latest_audit))
    for change, username in audit_rows:
        audit[change.alert_id] = (change, username)
    response = make_response(render_template(
        "dashboard/alerts.html", pagination=pagination, filters=filters, summary=summary, audit=audit,
    ))
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.patch("/api/alerts/<int:alert_id>/status")
@organization_admin_required
def update_alert_status(alert_id):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("status") not in ("open", "investigating", "resolved"):
        return jsonify(error="Geçerli durum değerleri: open, investigating, resolved."), 400

    retry_after = consume_limit("alert-status", current_user.id, 60, 60)
    if retry_after is not None:
        return jsonify(error="İstek sınırı aşıldı."), 429, {"Retry-After": str(retry_after)}
    try:
        # Acquire SQLite's write lock before reading the prior status for the audit record.
        organization_id = current_user.organization_id
        result = db.session.execute(update(Alert).where(
            Alert.id == alert_id, Alert.organization_id == organization_id,
            Alert.application_id.in_(organization_applications().with_entities(Application.id).statement),
        ).values(status=Alert.status))
        if result.rowcount != 1:
            db.session.rollback()
            return jsonify(error="Alarm bulunamadı."), 404
        alert = db.session.get(Alert, alert_id)
        if alert.status != data["status"]:
            now = utc_now()
            db.session.add(AlertStatusChange(alert_id=alert.id, administrator_id=current_user.id,
                                           old_status=alert.status, new_status=data["status"], changed_at=now))
            alert.status = data["status"]
            alert.updated_at = now
        db.session.flush()
        summary = alert_counts(organization_alerts_query())
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify(error="Alarm durumu kaydedilemedi."), 503

    response = jsonify(id=alert.id, status=alert.status, summary=summary)
    response.headers["Cache-Control"] = "no-store"
    return response


def _report_period():
    today = to_tr(utc_now()).date()
    try:
        end = datetime.strptime(request.args.get("to", today.isoformat()), "%Y-%m-%d").date()
        start = datetime.strptime(request.args.get("from", (today - timedelta(days=6)).isoformat()), "%Y-%m-%d").date()
    except ValueError:
        abort(400)
    if start > end or (end - start).days > 89 or start == date.min or end == date.max:
        abort(400)
    return start, end


def report_midnight(day):
    return datetime.combine(day, datetime.min.time(), tzinfo=ISTANBUL).astimezone(
        timezone.utc
    ).replace(tzinfo=None)


def _report_query(start, end):
    return LoginEvent.query.join(Application).filter(
        Application.organization_id == current_user.organization_id,
        LoginEvent.timestamp >= report_midnight(start),
        LoginEvent.timestamp < report_midnight(end + timedelta(days=1)),
    )


@dashboard_bp.get("/reports")
@organization_admin_required
def reports():
    return render_template("dashboard/reports.html", **report_data())


@dashboard_bp.get("/reports/export.pdf")
@organization_admin_required
def export_pdf():
    from app.dashboard.report_pdf import render_report
    data = report_data()
    data.pop("csv_limit")
    response = make_response(render_report(**data))
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = (
        f"attachment; filename=authshield-report-{data['start']}-{data['end']}.pdf"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def report_data():
    start, end = _report_period()
    query = _report_query(start, end)
    total, successful, failed, unique_ips = query.with_entities(
        func.count(LoginEvent.id),
        func.count().filter(LoginEvent.success.is_(True)),
        func.count().filter(LoginEvent.success.is_(False)),
        func.count(func.distinct(LoginEvent.ip_address)),
    ).one()
    top_ips = query.filter(LoginEvent.success.is_(False)).with_entities(
        LoginEvent.ip_address, func.count(LoginEvent.id)
    ).group_by(LoginEvent.ip_address).order_by(func.count(LoginEvent.id).desc()).limit(10).all()
    top_users = query.filter(LoginEvent.success.is_(False)).with_entities(
        LoginEvent.username, func.count(LoginEvent.id)
    ).group_by(LoginEvent.username).order_by(func.count(LoginEvent.id).desc()).limit(10).all()
    days = [start + timedelta(days=offset) for offset in range((end - start).days + 1)]
    day_bucket = case(*[
        (LoginEvent.timestamp < report_midnight(day + timedelta(days=1)), day.isoformat())
        for day in days
    ]).label("report_day")
    grouped = query.with_entities(day_bucket, LoginEvent.success, func.count()).group_by(
        day_bucket, LoginEvent.success
    )
    counts = {(day, success): count for day, success, count in grouped}
    daily = [(day, counts.get((day.isoformat(), True), 0), counts.get((day.isoformat(), False), 0))
             for day in days]
    return dict(start=start, end=end, daily=daily,
                           csv_limit=CSV_ROW_LIMIT,
                           total=total, successful=successful, failed=failed,
                           unique_ips=unique_ips, top_ips=top_ips, top_users=top_users)


@dashboard_bp.get("/reports/export.csv")
@organization_admin_required
def export_report():
    start, end = _report_period()
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["timestamp_istanbul", "application", "username", "ip_address", "result", "event_id"])
    def safe_cell(value):
        value = value or ""
        suspicious = isinstance(value, str) and value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@"))
        return "'" + value if suspicious else value
    rows = _report_query(start, end).order_by(LoginEvent.timestamp.asc(), LoginEvent.id.asc()).limit(CSV_ROW_LIMIT + 1)
    truncated = False
    for index, event in enumerate(rows):
        if index == CSV_ROW_LIMIT:
            truncated = True
            break
        writer.writerow([to_tr(event.timestamp).isoformat(), safe_cell(event.application.name),
                         safe_cell(event.username), event.ip_address,
                         "success" if event.success else "failed", safe_cell(event.event_id)])
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f"attachment; filename=authshield-report-{start}-{end}.csv"
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Report-Truncated"] = str(truncated).lower()
    return response


@dashboard_bp.get("/ip-management")
@organization_admin_required
def ip_management():
    entries = ManagedIP.query.filter_by(organization_id=current_user.organization_id).order_by(
        ManagedIP.is_active.desc(), ManagedIP.created_at.desc(), ManagedIP.id.desc()
    ).all()
    applications = organization_applications().filter_by(is_active=True).order_by(Application.name).all()
    application_ids = organization_applications().with_entities(Application.id).statement
    policies = {row.application_id: row for row in BlockPolicy.query.filter(BlockPolicy.application_id.in_(application_ids))}
    now = utc_now()
    block_query = TemporaryBlock.query.join(Application).filter(Application.organization_id == current_user.organization_id)
    active_blocks = block_query.filter(Application.is_active.is_(True), TemporaryBlock.starts_at <= now,
                                       TemporaryBlock.expires_at > now, TemporaryBlock.revoked_at.is_(None)).count()
    history = block_query.add_columns(Application.name, Application.is_active).order_by(
        TemporaryBlock.id.desc()
    ).paginate(page=max(1, request.args.get("page", 1, type=int)), per_page=30, error_out=False)
    return render_template("dashboard/ip_management.html", entries=entries, applications=applications,
                           policies=policies, history=history, now=now, active_blocks=active_blocks,
                           default_block_seconds=DEFAULT_BLOCK_SECONDS,
                           min_block_seconds=MIN_BLOCK_SECONDS, max_block_seconds=MAX_BLOCK_SECONDS,
                           watching=sum(entry.is_active and entry.action == "watch" for entry in entries),
                           blocklisted=sum(entry.is_active and entry.action == "blocklist" for entry in entries))


def block_admin_rate_limit():
    retry = consume_limit("block-administration", current_user.id, 30, 60)
    if retry is not None:
        return jsonify(error="İstek sınırı aşıldı."), 429, {"Retry-After": str(retry)}
    return None


def lock_owned_application(application_id, *, active_only=True):
    query = update(Application).where(
        Application.id == application_id, Application.organization_id == current_user.organization_id,
    )
    if active_only:
        query = query.where(Application.is_active.is_(True))
    return db.session.execute(query.values(last_event_at=Application.last_event_at)).rowcount == 1


@dashboard_bp.put("/api/ip-management/applications/<int:application_id>/policy")
@organization_admin_required
def save_block_policy(application_id):
    limited = block_admin_rate_limit()
    if limited is not None:
        return limited
    request.max_content_length = 4096
    data = request.get_json(silent=True)
    if (not isinstance(data, dict) or set(data) != {"enabled", "duration_seconds"}
            or type(data["enabled"]) is not bool or type(data["duration_seconds"]) is not int
            or not MIN_BLOCK_SECONDS <= data["duration_seconds"] <= MAX_BLOCK_SECONDS):
        return jsonify(error="Geçersiz otomatik engelleme ayarı."), 400
    if not lock_owned_application(application_id):
        db.session.rollback()
        return jsonify(error="Uygulama bulunamadı."), 404
    policy = db.session.get(BlockPolicy, application_id)
    if policy is None:
        policy = BlockPolicy(application_id=application_id)
        db.session.add(policy)
    policy.enabled = data["enabled"]
    policy.duration_seconds = data["duration_seconds"]
    db.session.commit()
    return jsonify(enabled=policy.enabled, duration_seconds=policy.duration_seconds)


@dashboard_bp.post("/api/ip-management/applications/<int:application_id>/blocks")
@organization_admin_required
def create_temporary_block(application_id):
    limited = block_admin_rate_limit()
    if limited is not None:
        return limited
    request.max_content_length = 4096
    data = request.get_json(silent=True)
    if (not isinstance(data, dict) or set(data) != {"ip_address", "reason", "duration_seconds"}
            or not isinstance(data["reason"], str) or not 1 <= len(data["reason"].strip()) <= 500
            or type(data["duration_seconds"]) is not int
            or not MIN_BLOCK_SECONDS <= data["duration_seconds"] <= MAX_BLOCK_SECONDS):
        return jsonify(error="IP adresi, gerekçe ve geçerli süre gereklidir."), 400
    try:
        ip = canonical_ip(data["ip_address"])
    except ValueError:
        return jsonify(error="Geçerli bir IP adresi girin."), 400
    if not lock_owned_application(application_id):
        db.session.rollback()
        return jsonify(error="Uygulama bulunamadı."), 404
    now = utc_now()
    if effective_blocks(application_id, now).filter_by(ip_address=ip).first():
        db.session.rollback()
        return jsonify(error="Bu uygulama ve IP için geçerli bir karar var."), 409
    block = decide_block(application_id, ip, data["reason"].strip(), "manual", now,
                         data["duration_seconds"], administrator_id=current_user.id)
    db.session.commit()
    return jsonify(id=block.id), 201


@dashboard_bp.delete("/api/ip-management/blocks/<int:block_id>")
@organization_admin_required
def revoke_temporary_block(block_id):
    limited = block_admin_rate_limit()
    if limited is not None:
        return limited
    owned_app_ids = organization_applications().with_entities(Application.id).statement
    result = db.session.execute(update(TemporaryBlock).where(
        TemporaryBlock.id == block_id, TemporaryBlock.application_id.in_(owned_app_ids),
        TemporaryBlock.revoked_at.is_(None),
    ).values(revoked_at=utc_now(), revoked_by=current_user.id))
    if result.rowcount != 1:
        db.session.rollback()
        return jsonify(error="Geçerli karar bulunamadı."), 404
    db.session.commit()
    return jsonify(id=block_id, revoked=True)


@dashboard_bp.post("/api/ip-management")
@organization_admin_required
def add_managed_ip():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="JSON nesnesi gereklidir."), 400
    try:
        if not isinstance(data.get("ip_address"), str) or "%" in data["ip_address"]:
            raise ValueError("Invalid scoped address")
        address = str(ipaddress.ip_address(data.get("ip_address", "")))
    except (TypeError, ValueError):
        return jsonify(error="Geçerli bir IP adresi girin."), 400
    action = data.get("action", "watch")
    reason = data.get("reason", "")
    if action not in ("watch", "blocklist") or not isinstance(reason, str) or len(reason) > 500:
        return jsonify(error="Geçersiz işlem veya açıklama."), 400
    entry = ManagedIP.query.filter_by(organization_id=current_user.organization_id, ip_address=address).first()
    if entry is None:
        entry = ManagedIP(organization_id=current_user.organization_id, ip_address=address,
                          action=action, reason=reason.strip(), created_by=current_user.id, is_active=True)
        db.session.add(entry)
    else:
        entry.action, entry.reason, entry.is_active = action, reason.strip(), True
    try:
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify(error="IP kaydı kaydedilemedi."), 503
    return jsonify(id=entry.id, ip_address=entry.ip_address, action=entry.action, is_active=entry.is_active), 201


@dashboard_bp.patch("/api/ip-management/<int:entry_id>")
@organization_admin_required
def update_managed_ip(entry_id):
    entry = ManagedIP.query.filter_by(id=entry_id, organization_id=current_user.organization_id).first_or_404()
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("is_active") not in (True, False):
        return jsonify(error="is_active boolean olmalıdır."), 400
    entry.is_active = data["is_active"]
    db.session.commit()
    return jsonify(id=entry.id, is_active=entry.is_active)


@dashboard_bp.get("/rules")
@organization_admin_required
def detection_rules():
    return render_template("dashboard/rules.html", rules=RULES)


@dashboard_bp.get("/ai-model")
@organization_admin_required
def ai_model():
    available = model_is_available()
    evaluation = None
    evaluation_error = None
    global_explanation = {"available": False, "message": "Model mevcut değil.", "features": []}
    latest_prediction = None
    if available:
        try:
            evaluation = evaluate_model()
        except Exception:
            current_app.logger.exception("AI model evaluation failed")
            evaluation_error = "Model mevcut ancak değerlendirme şu anda tamamlanamadı."
        try:
            global_explanation = global_shap_summary()
            if not global_explanation.get("available"):
                current_app.logger.warning("Global SHAP summary unavailable: %s", global_explanation.get("message"))
            rows = global_explanation.get("features", [])
            max_value = max((row["mean_abs_shap"] for row in rows), default=0.0)
            for row in rows:
                row["bar_width"] = round(100 * row["mean_abs_shap"] / max_value, 1) if max_value else 0
        except Exception:
            current_app.logger.exception("Global SHAP summary failed")
            global_explanation = {
                "available": False,
                "message": "Genel SHAP açıklaması şu anda hesaplanamadı.",
                "features": [],
            }

        # Never cross the signed-in administrator's organization boundary.
        latest_event = LoginEvent.query.join(Application).filter(
            Application.organization_id == current_user.organization_id,
        ).order_by(LoginEvent.timestamp.desc(), LoginEvent.id.desc()).first()
        if latest_event is not None:
            try:
                latest_features = features_for_login_event(db.session, latest_event)
                prediction = predict_event(latest_features)
                if prediction is not None:
                    explanation = prediction.get("explanation", {})
                    contributions = explanation.get("contributions", [])
                    maximum = max((abs(item["shap_value"]) for item in contributions), default=0.0)
                    for item in contributions:
                        item["bar_width"] = round(100 * abs(item["shap_value"]) / maximum, 1) if maximum else 0
                    if not explanation.get("available"):
                        current_app.logger.warning("Single-event SHAP explanation unavailable: %s", explanation.get("message"))
                    related_alert = organization_alerts_query().filter(
                        Alert.application_id == latest_event.application_id,
                        Alert.last_event_id == latest_event.id,
                        Alert.ml_probability.isnot(None),
                        db.or_(Alert.source_ip == latest_event.ip_address,
                               (Alert.source_ip.is_(None)) & (Alert.username == latest_event.username)),
                    ).order_by(Alert.risk_score.desc(), Alert.id.desc()).first() if not latest_event.success else None
                    latest_prediction = {
                        "risk_score": related_alert.risk_score if related_alert else None,
                        "timestamp": format_tr(latest_event.timestamp),
                        "class": prediction["class"],
                        "probability": prediction["probability"],
                        "features": latest_features,
                        "explanation": explanation,
                    }
                else:
                    latest_prediction = {
                        "timestamp": format_tr(latest_event.timestamp),
                        "error": "Model bu giriş olayı için tahmin üretemedi.",
                    }
            except Exception:
                current_app.logger.exception("Latest event prediction explanation failed")
                latest_prediction = {
                    "timestamp": format_tr(latest_event.timestamp),
                    "error": "Son giriş olayı için tahmin açıklaması hesaplanamadı.",
                }

    from pathlib import Path
    report = Path(current_app.root_path).parent / "experiments/authshield_lab_training/comparison.csv"
    lab = []
    if report.is_file():
        with report.open(encoding="utf-8-sig") as f:
            lab = list(csv.DictReader(f))
    return render_template("dashboard/ai_model.html", model_available=available, lab=lab,
                           features=FEATURE_NAMES, feature_labels=FEATURE_LABELS,
                           evaluation=evaluation,
                           evaluation_error=evaluation_error,
                           model_metadata=model_metadata() if available else None,
                           global_explanation=global_explanation,
                           latest_prediction=latest_prediction)


@dashboard_bp.route("/settings", methods=["GET", "POST"])
@organization_admin_required
def settings():
    form = ProfileSettingsForm(obj=current_user)
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        duplicate = User.query.filter(func.lower(User.email) == email, User.id != current_user.id).first()
        if duplicate:
            form.email.errors.append("Bu e-posta adresi başka bir hesapta kullanılıyor.")
        else:
            current_user.full_name = form.full_name.data.strip()
            current_user.email = email
            try:
                db.session.commit()
                flash("Hesap bilgileri kaydedildi.", "success")
                return redirect(url_for("dashboard.settings"))
            except SQLAlchemyError:
                db.session.rollback()
                flash("Ayarlar kaydedilemedi. Lütfen tekrar deneyin.", "danger")

    return render_settings(form)


def render_settings(form, password_form=None):
    try:
        db.session.execute(db.select(1)).scalar_one()
        database_status = "Çevrimiçi"
    except SQLAlchemyError:
        db.session.rollback()
        database_status = "Erişilemiyor"
    applications = organization_applications().all()
    active_count = sum(application.is_active for application in applications)
    connected_count = sum(application.is_active and application.last_event_at is not None for application in applications)
    response = make_response(render_template(
        "dashboard/settings.html", form=form, database_status=database_status,
        model_available=model_is_available(), application_count=len(applications),
        active_application_count=active_count, connected_application_count=connected_count,
        password_form=password_form or PasswordChangeForm(formdata=None),
        session_cookie_secure=current_app.config.get("SESSION_COOKIE_SECURE", False),
        csrf_enabled=current_app.config.get("WTF_CSRF_ENABLED", False),
        app_version=current_app.config.get("APP_VERSION"),
    ))
    response.headers["Cache-Control"] = "no-store"
    return response


@dashboard_bp.post("/settings/password")
@organization_admin_required
@fresh_login_required
def change_password():
    form = PasswordChangeForm()
    if form.validate_on_submit():
        user_id = current_user.id
        retry_after = consume_limit("password-change", user_id, 5, 60)
        if retry_after is not None:
            flash("Çok fazla deneme. Biraz sonra tekrar deneyin.", "warning")
            response = make_response(render_settings(ProfileSettingsForm(formdata=None, obj=current_user), form), 429)
            response.headers["Retry-After"] = str(retry_after)
            return response
        if not current_user.check_password(form.current_password.data):
            form.current_password.errors.append("Mevcut parola hatalı.")
        elif form.current_password.data == form.new_password.data:
            form.new_password.errors.append("Farklı bir parola seçin.")
        else:
            previous_hash = current_user.password_hash
            new_hash = generate_password_hash(form.new_password.data)
            try:
                changed = db.session.execute(update(User).where(
                    User.id == user_id, User.password_hash == previous_hash
                ).values(password_hash=new_hash)).rowcount
                if changed != 1:
                    db.session.rollback()
                    flash("Parola başka bir oturumda değiştirildi. Tekrar giriş yapın.", "warning")
                else:
                    db.session.commit()
                    logout_user()
                    session.clear()
                    flash("Parolanız değiştirildi. Yeni parolanızla giriş yapın.", "success")
                    return redirect(url_for("auth.login"))
            except SQLAlchemyError:
                db.session.rollback()
                flash("Parola kaydedilemedi. Lütfen tekrar deneyin.", "danger")
    return render_settings(ProfileSettingsForm(formdata=None, obj=current_user), form)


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
    if page_name == "alarms":
        return redirect(url_for("dashboard.alerts"))
    replacements = {"reports": "dashboard.reports", "ip-management": "dashboard.ip_management",
                    "rules": "dashboard.detection_rules", "ai-model": "dashboard.ai_model",
                    "settings": "dashboard.settings"}
    if page_name in replacements:
        return redirect(url_for(replacements[page_name]))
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


@dashboard_bp.post("/api/v1/ip-blocks/check")
@csrf.exempt
def check_temporary_block():
    request.max_content_length = 1024
    authorization = request.headers.get("Authorization", "")
    key = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
    if not key or len(key) > 256:
        return jsonify(error="Geçerli Bearer API anahtarı gereklidir."), 401
    key_hash = hash_api_key(key)
    application = Application.query.filter_by(api_key_hash=key_hash, is_active=True).first()
    if application is None:
        return jsonify(error="Geçersiz veya iptal edilmiş API anahtarı."), 401
    app_id = application.id
    retry_after = consume_limit("block-check", app_id, 120, 60)
    if retry_after is not None:
        return jsonify(error="İstek sınırı aşıldı."), 429, {"Retry-After": str(retry_after)}
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {"ip_address"}:
        return jsonify(error="Yalnızca ip_address alanı gereklidir."), 400
    try:
        ip = canonical_ip(data["ip_address"])
    except ValueError:
        return jsonify(error="Geçerli bir IP adresi gereklidir."), 400
    now = utc_now()
    expires_at, authorized_id = db.session.query(func.max(TemporaryBlock.expires_at), Application.id).select_from(
        Application
    ).outerjoin(TemporaryBlock, db.and_(
        TemporaryBlock.application_id == Application.id, TemporaryBlock.ip_address == ip,
        TemporaryBlock.starts_at <= now, TemporaryBlock.expires_at > now,
        TemporaryBlock.revoked_at.is_(None),
    )).filter(Application.id == app_id, Application.api_key_hash == key_hash, Application.is_active.is_(True)
              ).group_by(Application.id).first() or (None, None)
    if authorized_id is None:
        return jsonify(error="Geçersiz veya iptal edilmiş API anahtarı."), 401
    response = jsonify(blocked=expires_at is not None,
                       expires_at=expires_at.replace(tzinfo=timezone.utc).isoformat() if expires_at else None)
    response.headers["Cache-Control"] = "no-store"
    return response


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
        ip_address = canonical_ip(ip_address)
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
        db.session.flush()
        rule_alerts = detect_brute_force(event)
        maybe_auto_block(event, rule_alerts, utc_now())
        recorded_id = event.id
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        existing = LoginEvent.query.filter_by(application_id=application_id, event_id=event_id).first() if event_id else None
        if existing:
            if (existing.username, canonical_ip(existing.ip_address), existing.timestamp, existing.success) == (
                username.strip(), ip_address, parsed, success
            ):
                return jsonify(id=existing.id, status="duplicate"), 200
            return jsonify(error="event_id farklı bir olay için kullanılmış."), 409
        return jsonify(error="Olay kaydedilirken bir hata oluştu."), 500
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify(error="Olay kaydedilirken bir hata oluştu."), 500
    if not success:
        try:
            detect_ml_brute_force(recorded_id)
        except Exception:
            db.session.rollback()
            current_app.logger.warning("Optional login-event inference failed")
    return jsonify({"id": recorded_id, "status": "recorded"}), 201
