from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import engine
from app.intelligence.enrich import enrich_findings
from app.intelligence.feeds import FeedError, parse_epss, parse_kev
from app.models import Base, FeedSnapshot
from app.normalization.model import NormalizedFinding
from tests import fixtures as fx


class FakeFetcher:
    def __init__(self, kev=fx.KEV_JSON, epss=None, fail=False):
        self.kev_raw, self.epss_rows, self.fail = kev, epss or [], fail
        self.kev_calls = self.epss_calls = 0

    def kev(self):
        self.kev_calls += 1
        if self.fail:
            raise FeedError("down")
        return self.kev_raw

    def epss(self, cves):
        self.epss_calls += 1
        if self.fail:
            raise FeedError("down")
        return fx.epss_json([(c, p) for c, p in self.epss_rows if c in cves])


def nf(cve):
    return NormalizedFinding(category="dependency", title="t", description=None, severity="high", source_severity=None,
                             scanner_name="osv-scanner", scanner_version=None, native_finding_id=cve,
                             dedup_key=cve, cve_id=cve)


@pytest.fixture()
def db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


def test_parse_feeds():
    date, entries = parse_kev(fx.KEV_JSON)
    assert date == "2026-11-10" and entries == {"CVE-2021-23337": "2024-01-02"}
    assert parse_epss(fx.epss_json([("CVE-1-1", 0.25)]))["CVE-1-1"] == (0.25, 0.9, "2026-11-14")
    with pytest.raises(FeedError):
        parse_kev(b"not json")
    with pytest.raises(FeedError):
        parse_epss(b'{"nope": 1}')


def test_epss_out_of_range_probability_is_dropped():
    assert parse_epss(fx.epss_json([("CVE-2-2", 1.7), ("CVE-3-3", 0.1)])).keys() == {"CVE-3-3"}


def test_enrichment_sets_kev_epss_and_dates(db):
    findings = [nf("CVE-2021-23337"), nf("CVE-2020-8203")]
    info = enrich_findings(db, findings, FakeFetcher(epss=[("CVE-2021-23337", 0.5), ("CVE-2020-8203", 0.0123)]))
    a, b = findings
    assert (a.kev_status, a.kev_catalog_date, a.epss_probability, a.epss_date) == (True, "2026-11-10", 0.5, "2026-11-14")
    assert (b.kev_status, b.epss_probability) == (False, 0.0123)  # KEV "no" is a real answer, not missing
    assert info["kev"]["status"] == "ok" and info["epss"]["status"] == "ok" and info["kev"]["catalog_date"] == "2026-11-10"
    assert {s.source for s in db.scalars(select(FeedSnapshot))} == {"kev", "epss"}
    assert all(len(s.checksum) == 64 for s in db.scalars(select(FeedSnapshot)))


def test_cve_without_epss_score_stays_missing_not_zero(db):
    f = nf("CVE-2020-8203")
    enrich_findings(db, [f], FakeFetcher(epss=[]))
    assert f.epss_probability is None and f.epss_date is None and f.kev_status is False


def test_feeds_unavailable_leaves_everything_unknown(db):
    f = nf("CVE-2020-8203")
    info = enrich_findings(db, [f], FakeFetcher(fail=True))
    assert (f.kev_status, f.epss_probability) == (None, None)
    assert info["kev"]["status"] == "unavailable" and info["epss"]["status"] == "unavailable"


def test_fresh_snapshots_are_reused_without_refetching(db):
    fetcher = FakeFetcher(epss=[("CVE-2020-8203", 0.1)])
    enrich_findings(db, [nf("CVE-2020-8203")], fetcher)
    f = nf("CVE-2020-8203")
    enrich_findings(db, [f], fetcher)
    assert fetcher.kev_calls == 1 and fetcher.epss_calls == 1 and f.epss_probability == 0.1


def test_stale_cache_is_used_and_labelled_when_refresh_fails(db):
    first = FakeFetcher(epss=[("CVE-2020-8203", 0.1)])
    enrich_findings(db, [nf("CVE-2020-8203")], first, now=datetime.now(timezone.utc) - timedelta(days=3))
    f = nf("CVE-2020-8203")
    info = enrich_findings(db, [f], FakeFetcher(fail=True))
    assert f.epss_probability == 0.1 and info["epss"]["status"] == "stale" and info["kev"]["status"] == "stale"


def test_no_cves_means_no_feed_traffic(db):
    fetcher = FakeFetcher()
    info = enrich_findings(db, [], fetcher)
    assert fetcher.kev_calls == 0 and info["kev"]["status"] == "not_needed"


def test_live_fetcher_only_talks_to_allowlisted_https_hosts():
    from app.intelligence.feeds import http_get
    for url in ("http://www.cisa.gov/x", "https://evil.example/x", "https://169.254.169.254/latest"):
        with pytest.raises(FeedError):
            http_get(url)
