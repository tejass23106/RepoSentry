import json

from app.dependency_graph.extract import extract_graph, pkey
from tests import remfixtures as rf


def test_npm_v3_graph(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps(rf.LOCK))
    g = extract_graph(tmp_path)
    m = "package-lock.json"
    lod = g.packages[pkey("npm", m, "lodash", "4.17.15")]
    assert (lod.directness, lod.scope, lod.declared_range) == ("direct", "prod", "^4.17.15")
    mini = g.packages[pkey("npm", m, "minimist", "1.2.0")]
    assert (mini.directness, mini.scope, mini.declared_range) == ("transitive", "dev", None)
    mk = g.packages[pkey("npm", m, "mkdirp", "1.0.0")]
    assert (mk.directness, mk.scope, mk.declared_range) == ("direct", "dev", "^1.0.0")
    assert g.edges[(pkey("npm", m, "mkdirp", "1.0.0"), pkey("npm", m, "minimist", "1.2.0"))] == "^1.2.0"
    assert g.edges[(pkey("npm", m, "foo", "1.0.0"), pkey("npm", m, "semver", "5.7.0"))] == "^5.5.0"
    assert len(g.packages) == 10 and len(g.edges) == 3


def test_nested_copies_resolve_to_the_nearest_node_modules(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "^1"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^2"}},
        "node_modules/b": {"version": "1.5.0"},
        "node_modules/a/node_modules/b": {"version": "2.1.0"}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    g = extract_graph(tmp_path)
    a, b2 = pkey("npm", "package-lock.json", "a", "1.0.0"), pkey("npm", "package-lock.json", "b", "2.1.0")
    assert (a, b2) in g.edges and (a, pkey("npm", "package-lock.json", "b", "1.5.0")) not in g.edges
    assert g.packages[b2].directness == "transitive" and g.packages[pkey("npm", "package-lock.json", "b", "1.5.0")].directness == "transitive"


def test_lockfile_v1_and_requirements(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"a": "^1.0.0"}, "devDependencies": {"d": "^1"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1.0.0", "requires": {"c": "^3.0.0"}, "dependencies": {"c": {"version": "3.1.0"}}},
        "d": {"version": "1.1.0", "dev": True}, "c": {"version": "2.0.0"}}}))
    (tmp_path / "requirements.txt").write_text("Django==3.2.0  # pinned\nflask>=2\n-r other.txt\nrequests[security]==2.0.0 ; python_version>'3'\n")
    sub = tmp_path / "svc"
    sub.mkdir()
    (sub / "requirements-dev.txt").write_text("pytest==7.0.0\n")
    g = extract_graph(tmp_path)
    m = "package-lock.json"
    assert g.packages[pkey("npm", m, "a", "1.0.0")].directness == "direct"
    assert g.packages[pkey("npm", m, "d", "1.1.0")].scope == "dev"
    assert g.packages[pkey("npm", m, "c", "3.1.0")].directness == "transitive"
    assert (pkey("npm", m, "a", "1.0.0"), pkey("npm", m, "c", "3.1.0")) in g.edges  # nested copy wins over the hoisted one
    assert pkey("PyPI", "requirements.txt", "django", "3.2.0") in g.packages  # name canonicalised
    assert pkey("PyPI", "requirements.txt", "requests", "2.0.0") in g.packages
    assert pkey("PyPI", "svc/requirements-dev.txt", "pytest", "7.0.0") in g.packages
    assert not any(k[2] == "flask" for k in g.packages)  # unpinned: no installed version is known


def test_garbage_and_ignored_dirs(tmp_path):
    (tmp_path / "package-lock.json").write_text("{nope")
    nm = tmp_path / "node_modules" / "x"
    nm.mkdir(parents=True)
    (nm / "package-lock.json").write_text(json.dumps(rf.LOCK))
    assert extract_graph(tmp_path).packages == {}


def test_peer_dependencies_are_edges_with_their_ranges(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"lib": "^1"}},
        "node_modules/lib": {"version": "1.0.0", "peerDependencies": {"core": "^2.0.0"}},
        "node_modules/core": {"version": "2.1.0", "peer": True}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    g = extract_graph(tmp_path)
    assert g.edges[(pkey("npm", "package-lock.json", "lib", "1.0.0"), pkey("npm", "package-lock.json", "core", "2.1.0"))] == "^2.0.0"
