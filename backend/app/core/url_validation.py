"""FR-001 / SEC-01: accept only canonical public GitHub HTTPS repository URLs."""
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.errors import AppError

_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
MESSAGE = "Enter a supported public GitHub HTTPS repository URL."


@dataclass(frozen=True)
class RepoRef:
    owner: str
    name: str

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.name}"


def _fail() -> AppError:
    return AppError("INVALID_REPOSITORY_URL", MESSAGE, 422)


def parse_github_url(raw: str) -> RepoRef:
    raw = (raw or "").strip()
    if not raw or len(raw) > 300 or any(c.isspace() or ord(c) < 32 for c in raw):
        raise _fail()
    try:
        parts = urlsplit(raw)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        raise _fail()
    if parts.scheme != "https" or parts.netloc.lower() != "github.com":
        raise _fail()  # rejects other hosts, credentials, ports, ssh/file schemes
    if parts.query or parts.fragment:
        raise _fail()
    segments = parts.path.strip("/").split("/")
    if len(segments) != 2:
        raise _fail()
    owner, name = segments
    if name.endswith(".git"):
        name = name[:-4]
    if not _SEGMENT.match(owner) or not _SEGMENT.match(name):
        raise _fail()
    return RepoRef(owner=owner, name=name)
