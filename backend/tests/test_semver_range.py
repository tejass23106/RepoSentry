import pytest

from app.dependency_graph.semver_range import satisfies


@pytest.mark.parametrize("version,rng,expected", [
    ("4.17.21", "^4.17.15", True), ("5.0.0", "^4.17.15", False), ("4.17.14", "^4.17.15", False),
    ("0.2.5", "^0.2.3", True), ("0.3.0", "^0.2.3", False), ("0.0.3", "^0.0.3", True), ("0.0.4", "^0.0.3", False),
    ("1.9.9", "^1", True), ("2.0.0", "^1.x", False), ("0.0.9", "^0.0", True), ("0.1.0", "^0.0", False),
    ("1.2.9", "~1.2.3", True), ("1.3.0", "~1.2.3", False), ("1.9.0", "~1", True), ("2.0.0", "~1", False),
    ("1.2.5", "1.2.x", True), ("1.3.0", "1.2", False), ("1.2.3", "1.2.3", True), ("1.2.4", "=1.2.3", False),
    ("9.9.9", "*", True), ("9.9.9", "", True), ("3.1.0", "x", True),
    ("3.1.0", ">=1.2.3 <3", False), ("2.9.9", ">=1.2.3 <3", True), ("2.9.9", ">= 1.2.3 < 3", True),
    ("1.2.3", ">1.2.3", False), ("1.2.4", ">1.2.3", True), ("1.3.0", ">1.2", True), ("1.2.9", ">1.2", False),
    ("1.2.3", "<=1.2.3", True), ("1.2.9", "<=1.2", True), ("1.3.0", "<=1.2", False), ("1.2.3", "<1.2.3", False),
    ("1.0.0", "1.x || 3.x", True), ("2.0.0", "1.x || 3.x", False), ("3.5.0", "1.x || 3.x", True),
    ("2.0.0", "1.2.3 - 2.3.4", True), ("2.3.5", "1.2.3 - 2.3.4", False), ("2.9.0", "1.2.3 - 2.3", False),
    ("1.2.3", "1.2.3 - 2", True),
])
def test_ranges(version, rng, expected):
    assert satisfies(version, rng) is expected


@pytest.mark.parametrize("version,rng", [
    ("1.0.0", "latest"), ("1.0.0", "next"), ("1.0.0", "github:user/repo"), ("1.0.0", "file:../x"),
    ("1.0.0", "workspace:*"), ("1.0.0", "npm:other@^1"), ("1.0.0", "^1.0.0-beta.1"), ("1.0.0", None),
    ("1.0.0-beta.1", "^1.0.0"), ("not-a-version", "^1.0.0"), ("1.0", "^1.0.0"), ("1.0.0", "http://x/y.tgz"),
])
def test_unevaluable_is_unknown_not_false(version, rng):
    assert satisfies(version, rng) is None
