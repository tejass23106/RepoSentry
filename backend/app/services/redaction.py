"""SEC-06 / FR-006: secret values must never reach persisted artifacts, logs, API errors or exports."""
import json
import re

REDACTED = "[REDACTED]"

_BLOCKS = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")
_TOKENS = [re.compile(p) for p in (
    r"AKIA[0-9A-Z]{16}", r"ASIA[0-9A-Z]{16}",
    r"gh[pousr]_[A-Za-z0-9]{30,}", r"github_pat_[A-Za-z0-9_]{40,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}", r"AIza[0-9A-Za-z_-]{35}",
    r"sk_live_[0-9A-Za-z]{16,}", r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
)]
_KEY_VALUE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\w*)"
    r"(\"?\s*[:=]\s*\"?)([^\s\"',;\\]{6,})")
_GITLEAKS_FIELDS = ("Secret", "Match", "Line")


def scrub_text(text: str) -> str:
    text = _BLOCKS.sub(REDACTED, text)
    for pattern in _TOKENS:
        text = pattern.sub(REDACTED, text)
    return _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)


def scrub_artifact(tool: str, raw: bytes) -> bytes:
    """Structured redaction for Gitleaks, then a pattern pass over every tool's output."""
    text = raw.decode("utf-8", errors="replace")
    if tool == "gitleaks":
        try:
            data = json.loads(text)
            for item in data if isinstance(data, list) else []:
                for field in _GITLEAKS_FIELDS:
                    if field in item:
                        item[field] = REDACTED
            text = json.dumps(data, indent=1)
        except ValueError:
            pass
    return scrub_text(text).encode("utf-8")
