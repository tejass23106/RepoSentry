"""FR-009: attach EPSS and KEV with feed dates. Missing stays missing; feed failures are visible."""
import hashlib
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.intelligence.feeds import CVE_RE, EPSS_BATCH, FeedError, LiveFetcher, parse_epss, parse_kev
from app.models import EpssScore, FeedSnapshot, KevEntry
from app.normalization.model import NormalizedFinding

MAX_AGE = timedelta(hours=24)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _chunks(items: list, n: int):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _enrich_kev(db: Session, cves: list[str], findings, fetcher, now: datetime) -> dict:
    snap = db.scalars(select(FeedSnapshot).where(FeedSnapshot.source == "kev")
                      .order_by(FeedSnapshot.retrieved_at.desc())).first()
    if snap is None or now - _aware(snap.retrieved_at) > MAX_AGE:
        try:
            raw = fetcher.kev()
            date, entries = parse_kev(raw)
            snap = FeedSnapshot(source="kev", version_or_date=date, retrieved_at=now,
                                checksum=hashlib.sha256(raw).hexdigest(), record_count=len(entries))
            db.add(snap)
            db.flush()
            db.add_all(KevEntry(snapshot_id=snap.id, cve_id=c, date_added=d) for c, d in entries.items())
            db.flush()
        except FeedError:
            pass
    if snap is None:
        return {"status": "unavailable"}
    fresh = now - _aware(snap.retrieved_at) <= MAX_AGE
    known: set[str] = set()
    for chunk in _chunks(cves, 500):
        known.update(db.scalars(select(KevEntry.cve_id).where(KevEntry.snapshot_id == snap.id,
                                                              KevEntry.cve_id.in_(chunk))))
    for f in findings:
        if f.cve_id:
            f.kev_status, f.kev_catalog_date = f.cve_id in known, snap.version_or_date
    return {"status": "ok" if fresh else "stale", "snapshot_id": str(snap.id),
            "catalog_date": snap.version_or_date, "retrieved_at": _aware(snap.retrieved_at).isoformat()}


def _enrich_epss(db: Session, cves: list[str], findings, fetcher, now: datetime) -> dict:
    latest: dict[str, tuple[EpssScore, FeedSnapshot]] = {}
    rows = []
    for chunk in _chunks(cves, 500):
        rows += db.execute(select(EpssScore, FeedSnapshot).join(FeedSnapshot, FeedSnapshot.id == EpssScore.snapshot_id)
                           .where(EpssScore.cve_id.in_(chunk))).all()
    for score, snap in sorted(rows, key=lambda r: _aware(r[1].retrieved_at), reverse=True):
        latest.setdefault(score.cve_id, (score, snap))
    todo = [c for c in cves if c not in latest or now - _aware(latest[c][1].retrieved_at) > MAX_AGE]
    failed = False
    if todo:
        fetched, raws = {}, []
        try:
            for chunk in _chunks(todo, EPSS_BATCH):
                raw = fetcher.epss(chunk)
                raws.append(raw)
                fetched.update(parse_epss(raw))
        except FeedError:
            failed = True
        if fetched:
            dates = [d for _, _, d in fetched.values() if d]
            snap = FeedSnapshot(source="epss", version_or_date=max(dates) if dates else now.date().isoformat(),
                                retrieved_at=now, checksum=hashlib.sha256(b"".join(raws)).hexdigest(),
                                record_count=len(fetched))
            db.add(snap)
            db.flush()
            for cve, (p, pct, d) in fetched.items():
                row = EpssScore(snapshot_id=snap.id, cve_id=cve, probability=p, percentile=pct, score_date=d)
                db.add(row)
                latest[cve] = (row, snap)
            db.flush()
    used = set()
    for f in findings:
        if f.cve_id and f.cve_id in latest:
            score, snap = latest[f.cve_id]
            f.epss_probability, f.epss_percentile, f.epss_date = score.probability, score.percentile, score.score_date
            used.add(str(snap.id))
    if failed:
        return {"status": "stale" if used else "unavailable", "snapshot_ids": sorted(used)}
    return {"status": "ok", "snapshot_ids": sorted(used)}


def enrich_findings(db: Session, findings: list[NormalizedFinding], fetcher=None, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    cves = sorted({f.cve_id for f in findings if f.cve_id and CVE_RE.match(f.cve_id)})
    if not cves:
        return {"kev": {"status": "not_needed"}, "epss": {"status": "not_needed"}}
    fetcher = fetcher or LiveFetcher()
    info = {"kev": _enrich_kev(db, cves, findings, fetcher, now), "epss": _enrich_epss(db, cves, findings, fetcher, now)}
    db.commit()
    return info
