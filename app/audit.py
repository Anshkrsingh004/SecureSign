"""Audit-log helper.

Every sign and verify operation — success *and* failure — is recorded here, so
the document detail endpoint can surface a full history. The helper only adds
the row to the session; the calling service commits, so the audit entry lands in
the same transaction as whatever it describes.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.models import AuditLog


def record_audit(
    db: Session,
    *,
    event_type: str,
    result: str,
    doc_id: str | None = None,
    actor: str | None = None,
    detail: str | None = None,
) -> AuditLog:
    """Add an audit entry to the session (does not commit)."""
    entry = AuditLog(
        type=event_type,
        result=result,
        doc_id=doc_id,
        actor=actor,
        detail=detail,
    )
    db.add(entry)
    return entry
