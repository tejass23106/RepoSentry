import pytest

from app.remediation.compat import EFFORT, classify, effort_for
from app.remediation.versions import resolves, update_class


@pytest.mark.parametrize("a,b,expected", [
    ("1.2.3", "1.2.4", "patch"), ("1.2.3", "1.3.0", "minor"), ("1.2.3", "2.0.0", "major"), ("0.21.0", "1.6.0", "major"),
    ("1.2.3", "1.2.3", "unknown"), ("2.0.0", "1.0.0", "unknown"), ("x", "1.0.0", "unknown"), ("3.2", "3.2.1", "patch"),
])
def test_update_class(a, b, expected):
    assert update_class(a, b) == expected


def test_resolves_uses_the_advisory_ranges():
    ranges = [["0", "5.7.2"], ["6.0.0", "6.3.1"], ["7.0.0", "7.5.2"]]
    assert resolves(ranges, None, "5.7.2") and resolves(ranges, None, "5.7.9") and resolves(ranges, None, "6.3.1")
    assert not resolves(ranges, None, "5.7.1") and not resolves(ranges, None, "6.1.0") and not resolves(ranges, None, "7.0.0")
    assert resolves([["0", None]], None, "9.9.9") is False  # no fix exists in this range
    assert resolves(None, "1.2.6", "1.2.6") and not resolves(None, "1.2.6", "1.2.3")  # fallback without ranges
    assert not resolves(ranges, None, "garbage")


@pytest.mark.parametrize("kw,label", [
    (dict(eco="npm", d="direct", decl="^4.17.15", par=[], t="4.17.21", c="patch"), "constraint_consistent"),
    (dict(eco="npm", d="direct", decl="^0.21.0", par=[], t="1.6.0", c="major"), "conflict"),
    (dict(eco="npm", d="transitive", decl=None, par=[("mkdirp@1.0.0", "^1.2.0")], t="1.2.6", c="patch"), "constraint_consistent"),
    (dict(eco="npm", d="transitive", decl=None, par=[("express@4.0.0", "*")], t="3.1.0", c="major"), "major_review"),
    (dict(eco="npm", d="transitive", decl=None, par=[("a@1", "^1.0.0"), ("b@1", "^2.0.0")], t="1.5.0", c="minor"), "conflict"),
    (dict(eco="npm", d="direct", decl="latest", par=[], t="2.0.0", c="major"), "unknown"),
    (dict(eco="npm", d="transitive", decl=None, par=[], t="1.0.1", c="patch"), "unknown"),
    (dict(eco="PyPI", d="direct", decl=None, par=[], t="3.2.5", c="patch"), "constraint_consistent"),
    (dict(eco="PyPI", d="direct", decl=None, par=[], t="4.0.0", c="major"), "major_review"),
    (dict(eco="Go", d=None, decl=None, par=[], t="1.2.4", c="patch"), "unknown"),
    (dict(eco="npm", d="direct", decl="^1.0.0", par=[], t="1.0.1", c="unknown"), "unknown"),
])
def test_compatibility_labels(kw, label):
    got, evidence = classify(kw["eco"], kw["d"], kw["decl"], kw["par"], kw["t"], kw["c"])
    assert got == label and evidence
    assert "build" not in evidence.lower() or "not a build or test result" in evidence.lower()  # never claims success


def test_effort_units():
    assert [effort_for(c, "constraint_consistent") for c in ("patch", "minor", "major")] == [1, 2, 5]
    assert effort_for("patch", "conflict") == EFFORT["conflict"] == 8
    assert effort_for("patch", "unknown") == 2 and effort_for("unknown", "unknown") == 3
