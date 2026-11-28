"""Structured JSON logs (NFR-10). Every string value passes through the secret scrubber (SEC-06)."""
import json
import logging
import sys
from datetime import datetime, timezone

from app.services.redaction import scrub_text


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {"ts": datetime.now(timezone.utc).isoformat(), "level": record.levelname,
                   "event": scrub_text(record.getMessage())}
        for key, value in getattr(record, "fields", {}).items():
            payload[key] = scrub_text(value) if isinstance(value, str) else value
        return json.dumps(payload, default=str)


def get_logger() -> logging.Logger:
    logger = logging.getLogger("reposentry")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger


def log_event(event: str, **fields) -> None:
    get_logger().info(event, extra={"fields": fields})
