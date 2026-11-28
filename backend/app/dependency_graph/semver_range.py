"""npm-style semver range matching (^, ~, x-ranges, hyphen, comparators, ||).
satisfies() returns None when a range or version can't be evaluated (tags, URLs, prereleases): unknown, not false."""
import re

_OP = r"(\^|~>|~|>=|<=|>|<|=)"
_ANY = ("x", "X", "*")


def _partial(s: str) -> list[int]:
    s = s.strip()
    if s[:1] in ("v", "V"):
        s = s[1:]
    if s == "":
        return []
    nums: list[int] = []
    parts = s.split(".")
    if len(parts) > 3:
        raise ValueError(s)
    for p in parts:
        if p in _ANY:
            break
        if not p.isdigit():
            raise ValueError(s)
        nums.append(int(p))
    return nums


def _lower(nums):
    return tuple(nums + [0] * (3 - len(nums)))


def _bump(nums, i):
    t = nums[:i] + [nums[i] + 1]
    return tuple(t + [0] * (3 - len(t)))


_NEVER = [("<", (0, 0, 0))]


def _comparators(token: str):
    m = re.match(rf"^{_OP}?(.+)$", token)
    op, nums = m.group(1) or "", _partial(m.group(2))
    n = len(nums)
    if op in ("", "="):
        if n == 0:
            return []
        return [("==", tuple(nums))] if n == 3 else [(">=", _lower(nums)), ("<", _bump(nums, n - 1))]
    if op == "^":
        if n == 0:
            return []
        nz = next((i for i, x in enumerate(nums) if x != 0), n - 1)
        return [(">=", _lower(nums)), ("<", _bump(nums, nz))]
    if op in ("~", "~>"):
        if n == 0:
            return []
        return [(">=", _lower(nums)), ("<", _bump(nums, 0 if n == 1 else 1))]
    if op == ">=":
        return [] if n == 0 else [(">=", _lower(nums))]
    if op == ">":
        if n == 0:
            return _NEVER
        return [(">", tuple(nums))] if n == 3 else [(">=", _bump(nums, n - 1))]
    if op == "<=":
        if n == 0:
            return []
        return [("<=", tuple(nums))] if n == 3 else [("<", _bump(nums, n - 1))]
    if op == "<":
        return _NEVER if n == 0 else [("<", _lower(nums))]
    raise ValueError(token)


def _holds(v, cmp):
    op, t = cmp
    return {"==": v == t, ">=": v >= t, ">": v > t, "<=": v <= t, "<": v < t}[op]


def _alt(alt: str):
    alt = alt.strip()
    hy = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
    if hy:
        lo, hi = _partial(hy.group(1)), _partial(hy.group(2))
        out = [] if not lo else [(">=", _lower(lo))]
        if hi:
            out.append(("<=", tuple(hi)) if len(hi) == 3 else ("<", _bump(hi, len(hi) - 1)))
        return out
    alt = re.sub(rf"{_OP}\s+", r"\1", alt)
    out = []
    for tok in alt.split():
        out += _comparators(tok)
    return out


def satisfies(version: str, rng: str | None) -> bool | None:
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", (version or "").split("+")[0])
    if not m or rng is None:
        return None
    v = tuple(int(x) for x in m.groups())
    try:
        results = [all(_holds(v, c) for c in _alt(a)) for a in rng.strip().split("||")]
    except (ValueError, AttributeError):
        return None
    return any(results)
