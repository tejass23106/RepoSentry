from dataclasses import dataclass, field

RISK_SCALE = 10  # CP-SAT needs integers: risk score x10 (one decimal of the 0-100 score is kept)


@dataclass(frozen=True)
class Candidate:
    id: str                 # unique id
    sort_key: str           # stable display id; breaks every tie
    instance: str           # package instance: at most one target version per instance
    effort: int
    covers: frozenset       # eligible finding ids this update resolves


@dataclass
class Problem:
    risks: dict             # finding id -> scaled integer risk
    candidates: list
    budget: int
    incompatible: list = field(default_factory=list)  # pairs of candidate ids that cannot both be selected
    finding_order: list = field(default_factory=list)  # finding ids, highest risk first (stable)


@dataclass
class Solution:
    selected: list
    status: str             # OPTIMAL | FEASIBLE | INFEASIBLE | UNKNOWN | ERROR | HEURISTIC
    runtime_ms: int = 0
    fallback: str | None = None


def adjacency(pairs) -> dict:
    adj: dict = {}
    for a, b in pairs:
        adj.setdefault(a, set()).add(b)
        adj.setdefault(b, set()).add(a)
    return adj
