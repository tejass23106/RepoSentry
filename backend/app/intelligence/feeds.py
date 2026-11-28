"""EPSS and CISA KEV retrieval. Fixed HTTPS hosts only; no redirects; bounded size; public IPs only (SEC-02)."""
import json
import re
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from app.core.errors import AppError
from app.core.netguard import assert_public_host

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
ALLOWED_HOSTS = {"www.cisa.gov", "api.first.org"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
EPSS_BATCH = 100


class FeedError(Exception):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_get(url: str, max_bytes: int = 8 * 1024 * 1024, timeout: int = 20) -> bytes:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise FeedError("host not allowed")
    try:
        assert_public_host(parts.hostname)
        with build_opener(_NoRedirect).open(Request(url, headers={"User-Agent": "RepoSentry/0.3"}), timeout=timeout) as r:
            data = r.read(max_bytes + 1)
    except (AppError, OSError, ValueError) as exc:
        raise FeedError(type(exc).__name__)
    if len(data) > max_bytes:
        raise FeedError("response too large")
    return data


class LiveFetcher:
    def kev(self) -> bytes:
        return http_get(KEV_URL)

    def epss(self, cves: list[str]) -> bytes:
        ids = [c for c in cves if CVE_RE.match(c)]  # validated before it reaches a URL
        return http_get(f"{EPSS_URL}?cve={','.join(ids)}&limit={EPSS_BATCH}")


def parse_kev(raw: bytes) -> tuple[str, dict[str, str | None]]:
    """Return (catalog_date, {cve_id: date_added})."""
    try:
        data = json.loads(raw)
        date = (data.get("dateReleased") or data.get("catalogVersion") or "")[:10]
        entries = {v["cveID"]: v.get("dateAdded") for v in data["vulnerabilities"] if "cveID" in v}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise FeedError("unreadable KEV catalog")
    if not date:
        raise FeedError("KEV catalog has no date")
    return date, entries


def parse_epss(raw: bytes) -> dict[str, tuple[float, float | None, str | None]]:
    """Return {cve_id: (probability, percentile, score_date)}. Probabilities stay in 0-1."""
    try:
        out = {}
        for row in json.loads(raw)["data"]:
            p = float(row["epss"])
            if not 0.0 <= p <= 1.0:
                continue
            pct = float(row["percentile"]) if row.get("percentile") not in (None, "") else None
            out[row["cve"]] = (p, pct, row.get("date"))
        return out
    except (ValueError, KeyError, TypeError):
        raise FeedError("unreadable EPSS response")
