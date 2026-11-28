"""FR-016: label an update against declared constraints. No label ever claims build or test success."""
from app.dependency_graph.semver_range import satisfies

LABELS = ("constraint_consistent", "major_review", "conflict", "unknown")
EFFORT = {"patch": 1, "minor": 2, "major": 5, "conflict": 8, "unknown": 3}  # relative units, not hours


def effort_for(update_class: str, compat: str, table: dict | None = None) -> int:
    t = table or EFFORT
    if compat == "conflict":
        return t["conflict"]
    base = t.get(update_class, t["unknown"])
    return base + 1 if compat == "unknown" and update_class != "unknown" else base


def classify(ecosystem: str, directness: str | None, declared: str | None, parents: list[tuple[str, str | None]],
             target: str, uclass: str) -> tuple[str, str]:
    """Returns (label, evidence). parents: [(parent 'name@version', requested range)]."""
    if uclass == "unknown":
        return "unknown", "Versions could not be compared."
    constraints = ([("the project manifest", declared)] if declared else []) + [(p, r) for p, r in parents]
    if constraints and ecosystem != "npm":
        return "unknown", "Version constraints for this ecosystem are not evaluated yet."
    verdicts = [(src, rng, satisfies(target, rng)) for src, rng in constraints]
    for src, rng, ok in verdicts:
        if ok is False:
            return "conflict", f"{target} is outside '{rng}' required by {src}."
    for src, rng, ok in verdicts:
        if ok is None:
            return "unknown", f"Could not evaluate '{rng}' required by {src}."
    if not constraints:
        if directness == "direct":
            return _by_class(uclass, "Direct dependency with no version range to violate (for example an exact pin).")
        return "unknown", "No dependency constraints were available for this package."
    return _by_class(uclass, f"{target} satisfies all {len(constraints)} declared range(s).")


def _by_class(uclass: str, evidence: str) -> tuple[str, str]:
    if uclass == "major":
        return "major_review", evidence + " It is a major version change, so review it."
    return "constraint_consistent", evidence + " This is not a build or test result."
