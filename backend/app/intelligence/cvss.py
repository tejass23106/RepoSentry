"""CVSS v3.0/v3.1 base score from a vector string (FIRST specification). v4 vectors are stored but not scored."""
import math
import re

_VEC = re.compile(r"^CVSS:3\.([01])/(.+)$")
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(x: float, minor: str) -> float:
    if minor == "0":
        return math.ceil(x * 10) / 10
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss_version(vector: str | None) -> str | None:
    if not vector:
        return None
    m = re.match(r"^CVSS:(\d\.\d)/", vector)
    return m.group(1) if m else None


def base_score_v3(vector: str | None) -> float | None:
    """Return the base score, or None if the vector is not a valid CVSS 3.x vector."""
    m = _VEC.match(vector or "")
    if not m:
        return None
    try:
        metrics = dict(p.split(":", 1) for p in m.group(2).split("/"))
        scope = metrics["S"]
        iss = 1 - (1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]]) * (1 - _CIA[metrics["A"]])
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * _PR[scope][metrics["PR"]] * _UI[metrics["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    raw = impact + expl if scope == "U" else 1.08 * (impact + expl)
    return _roundup(min(raw, 10), m.group(1))


def severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "info"
