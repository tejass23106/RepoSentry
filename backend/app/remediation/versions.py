from packaging.version import InvalidVersion, Version


def parse(v: str | None) -> Version | None:
    try:
        return Version(v) if v else None
    except InvalidVersion:
        return None


def update_class(installed: str, target: str) -> str:
    a, b = parse(installed), parse(target)
    if a is None or b is None or b <= a:
        return "unknown"
    ra, rb = (list(a.release) + [0, 0, 0])[:3], (list(b.release) + [0, 0, 0])[:3]
    if rb[0] != ra[0]:
        return "major"
    return "minor" if rb[1] != ra[1] else "patch"


def resolves(ranges: list | None, fixed_version: str | None, target: str) -> bool:
    """Does `target` leave a finding's advisory? Uses the advisory's affected ranges; unparseable means no."""
    t = parse(target)
    if t is None:
        return False
    if ranges:
        for intro, fixed in ranges:
            lo = parse(intro) if intro not in (None, "0") else Version("0")
            hi = parse(fixed) if fixed else None
            if lo is None or (fixed and hi is None):
                return False
            if lo <= t and (hi is None or t < hi):
                return False
        return True
    f = parse(fixed_version)
    return f is not None and t >= f
