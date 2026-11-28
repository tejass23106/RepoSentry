"""Transparent v1 priority heuristic (PRD 11). A sorting aid, not a probability of compromise.
Weights and buckets are hypotheses to test; every score stores the tables that produced it."""
from datetime import datetime, timezone

from app.normalization.model import NormalizedFinding

MODEL_NAME = "reposentry-heuristic"
MODEL_VERSION = "1.0.0"
MODEL_ID = f"{MODEL_NAME}@{MODEL_VERSION}"

WEIGHTS = {"impact": 0.35, "threat": 0.30, "context": 0.20, "evidence": 0.15}
SEVERITY_IMPACT = {"critical": 90, "high": 75, "medium": 50, "low": 25, "info": 10}
EPSS_BUCKETS = [(0.01, 10), (0.05, 25), (0.10, 40), (0.30, 60), (0.60, 80), (1.01, 95)]  # p < bound -> score
CONFIDENCE_EVIDENCE = {"high": 90, "medium": 60, "low": 30}
CORROBORATION_BONUS = 10
SCOPE_CONTEXT = {"prod": 80, "dev": 30}
DIRECTNESS_CONTEXT = {"direct": 70, "transitive": 50}
KEV_FLOOR = 85
BANDS = [(85, "Critical"), (65, "High"), (40, "Medium"), (0, "Low")]

MAPPING = {"severity_impact": SEVERITY_IMPACT, "epss_buckets_p_lt": EPSS_BUCKETS,
           "confidence_evidence": CONFIDENCE_EVIDENCE, "scope_context": SCOPE_CONTEXT,
           "directness_context": DIRECTNESS_CONTEXT, "kev_floor": KEV_FLOOR, "bands_min": BANDS,
           "corroboration_bonus": CORROBORATION_BONUS}


def band_for(score: float) -> str:
    return next(name for floor, name in BANDS if score >= floor)


def _impact(f: NormalizedFinding):
    if f.cvss_score is not None:
        return f.cvss_score * 10, f"CVSS {f.cvss_version or ''} base score {f.cvss_score} (from vector)".replace("  ", " ")
    if f.severity in SEVERITY_IMPACT:
        label = {"scanner": f"scanner severity '{f.source_severity}'", "category_default": "category default severity",
                 "cvss": "severity"}.get(f.severity_source, "severity")
        return SEVERITY_IMPACT[f.severity], f"{label} mapped to {f.severity}"
    return None, "no CVSS vector or usable severity"


def _threat(f: NormalizedFinding):
    if f.epss_probability is None:
        why = "not a CVE finding" if not f.cve_id else "EPSS not available"
        return None, why
    value = next(score for bound, score in EPSS_BUCKETS if f.epss_probability < bound)
    return value, f"EPSS {f.epss_probability:.4f} as of {f.epss_date}"


def _context(f: NormalizedFinding):
    parts, notes = [], []
    if f.dependency_scope in SCOPE_CONTEXT:
        parts.append(SCOPE_CONTEXT[f.dependency_scope]); notes.append(f"{f.dependency_scope} dependency")
    if f.directness in DIRECTNESS_CONTEXT:
        parts.append(DIRECTNESS_CONTEXT[f.directness]); notes.append(f.directness)
    if not parts:
        return None, "no repository context available (exposure and reachability are unknown)"
    return sum(parts) / len(parts), f"{', '.join(notes)} (inferred from {f.context_source or 'manifest'})"


def _evidence(f: NormalizedFinding):
    base = CONFIDENCE_EVIDENCE.get(f.confidence)
    if base is None:
        return None, "scanner provides no confidence"
    sources = {e.source for e in f.evidence}
    if len(sources) > 1:
        return min(100, base + CORROBORATION_BONUS), f"confidence '{f.confidence}', corroborated by {len(sources)} sources"
    return base, f"scanner confidence '{f.confidence}'"


def score_finding(f: NormalizedFinding, weights: dict | None = None) -> None:
    w = weights or WEIGHTS
    parts = {"impact": _impact(f), "threat": _threat(f), "context": _context(f), "evidence": _evidence(f)}
    available = {k: v for k, (v, _) in parts.items() if v is not None}
    total_w = sum(w[k] for k in available)
    comps = {}
    for k, (value, source) in parts.items():
        eff = w[k] / total_w if value is not None and total_w else 0.0
        comps[k] = {"value": value, "source": source, "weight": w[k], "effective_weight": round(eff, 4),
                    "contribution": round(value * eff, 2) if value is not None else None, "available": value is not None}
    raw = sum(c["contribution"] for c in comps.values() if c["available"]) if available else None
    score, floor = raw, False
    if f.kev_status is True and (score is None or score < KEV_FLOOR):
        score, floor = float(KEV_FLOOR), True
    if score is not None:
        score = round(score, 1)
    f.score = score
    f.score_band = band_for(score) if score is not None else "Unscored"
    f.scoring_model_version = MODEL_ID
    f.score_computed_at = datetime.now(timezone.utc)
    f.score_breakdown = {
        "model": MODEL_NAME, "version": MODEL_VERSION, "components": comps, "weights": w,
        "raw_score": round(raw, 1) if raw is not None else None,
        "kev_floor_applied": floor,
        "flags": {"incomplete_context": not comps["context"]["available"],
                  "missing_components": [k for k, c in comps.items() if not c["available"]]},
        "mapping": MAPPING,
    }
