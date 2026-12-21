"""Structured (JSON) logging for the application logger.

Logs go to stdout as one JSON object per line, which is exactly what Cloud Run
ingests into Cloud Logging. We configure a dedicated ``securesign`` logger (not
the root logger) so we don't disturb pytest or uvicorn's own logging.

SECURITY: the access log records only method, path, status, duration, and
client host. It never records request/response bodies, query strings, or
headers — the ``Authorization`` header carries the bearer token, so dumping
headers would leak credentials. Only the curated fields below are emitted.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone

#: Access-log logger used by the request-logging middleware.
ACCESS_LOGGER = "securesign.access"

#: The only extra fields the formatter will emit, so nothing sensitive leaks in.
_ALLOWED_EXTRAS = ("method", "path", "status", "duration_ms", "client", "event")


class JsonFormatter(logging.Formatter):
    """Render a log record as a single-line JSON object with curated fields."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "time": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in _ALLOWED_EXTRAS:
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Attach a JSON stdout handler to the ``securesign`` logger (idempotent)."""
    logger = logging.getLogger("securesign")
    logger.setLevel(level)
    logger.propagate = False  # don't double-log through the root logger
    # Replace any handlers so repeated calls (e.g. test lifespans) don't stack.
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
