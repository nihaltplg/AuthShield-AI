"""Application-scoped temporary login decisions; no network enforcement."""
from datetime import timedelta
import ipaddress

from sqlalchemy import func

from app import db
from app.models import BlockPolicy, LoginEvent, TemporaryBlock


MIN_BLOCK_SECONDS = 60
MAX_BLOCK_SECONDS = 3600
DEFAULT_BLOCK_SECONDS = 300
AUTO_MIN_SCORE = 80


def canonical_ip(value):
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        raise ValueError("Invalid address")
    address = ipaddress.ip_address(value)
    return str(getattr(address, "ipv4_mapped", None) or address)


def effective_blocks(application_id, now):
    return TemporaryBlock.query.filter(
        TemporaryBlock.application_id == application_id, TemporaryBlock.revoked_at.is_(None),
        TemporaryBlock.starts_at <= now, TemporaryBlock.expires_at > now,
    )


def decide_block(application_id, ip_address, reason, source, now, seconds, **evidence):
    block = TemporaryBlock(application_id=application_id, ip_address=ip_address, reason=reason, source=source,
                           starts_at=now, expires_at=now + timedelta(seconds=seconds), **evidence)
    db.session.add(block)
    return block


def maybe_auto_block(event, alerts, now):
    if not alerts or not now - timedelta(seconds=30) <= event.timestamp <= now + timedelta(seconds=30):
        return
    policy = db.session.get(BlockPolicy, event.application_id)
    if policy is None or not policy.enabled:
        return
    address = ipaddress.ip_address(event.ip_address)
    if not address.is_global or address.is_multicast:
        return
    candidate = max((alert for alert in alerts if alert.source_ip == event.ip_address
                     and alert.risk_score >= AUTO_MIN_SCORE and alert.status != "resolved"),
                    key=lambda alert: alert.risk_score, default=None)
    if candidate is None:
        return
    # A later failure or a successful login from this address vetoes an automatic decision.
    failures, total, latest = LoginEvent.query.filter(
        LoginEvent.application_id == event.application_id, LoginEvent.ip_address == event.ip_address,
        LoginEvent.timestamp >= event.timestamp - timedelta(seconds=300),
    ).with_entities(func.count().filter(LoginEvent.success.is_(False)),
                    func.count(), func.max(LoginEvent.timestamp)).one()
    if latest > event.timestamp or failures != total:
        return
    if TemporaryBlock.query.filter_by(application_id=event.application_id, ip_address=event.ip_address).filter(
        TemporaryBlock.expires_at > now,
    ).first():
        return
    # One automatic decision per alert, including after an administrator revokes it.
    db.session.flush()
    if TemporaryBlock.query.filter_by(application_id=event.application_id, ip_address=event.ip_address,
                                      source="auto", alert_id=candidate.id).first():
        return
    decide_block(event.application_id, event.ip_address, candidate.description, "auto", now,
                 policy.duration_seconds, alert_id=candidate.id)
