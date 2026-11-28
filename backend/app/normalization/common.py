import hashlib
import re

from app.services.redaction import scrub_text

SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "MODERATE": "medium",
            "LOW": "low", "INFO": "info", "UNKNOWN": "unknown"}
_CWE = re.compile(r"CWE-\d+", re.I)


def rel_path(path: str | None, root: str) -> str | None:
    """Make scanner paths relative to the scanned directory so host paths never leak into results."""
    if not path:
        return None
    root = root.rstrip("/")
    if root and path.startswith(root + "/"):
        path = path[len(root) + 1:]
    return path.lstrip("/") or None


def display_id(key: str) -> str:
    return "RS-" + hashlib.sha256(key.encode()).hexdigest()[:8].upper()


def cwe_list(value) -> list[str]:
    items = value if isinstance(value, list) else [value] if value else []
    out: list[str] = []
    for item in items:
        for m in _CWE.findall(str(item)):
            cwe = m.upper()
            if cwe not in out:
                out.append(cwe)
    return out


def snippet(text: str | None, max_chars: int = 600) -> str | None:
    return scrub_text(text)[:max_chars] if text else None


def short_hash(text: str) -> str:
    return hashlib.sha256(" ".join((text or "").split()).encode()).hexdigest()[:16]
