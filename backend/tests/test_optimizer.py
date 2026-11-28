import itertools

import pytest

from app.optimizer.cpsat import solve_cpsat
from app.optimizer.greedy import solve_finding_first, solve_greedy
from app.optimizer.model import Candidate, Problem


def cand(i, effort, covers, instance=None):
    return Candidate(i, f"AC-{i}", instance or i, effort, frozenset(covers))


def value(p, sel):
    by = {c.id: c for c in p.candidates}
    return sum(p.risks[f] for f in set().union(*(by[i].covers for i in sel)) if sel) if sel else 0


def brute_force(p):
    best = 0
    for r in range(len(p.candidates) + 1):
        for combo in itertools.combinations(p.candidates, r):
            if sum(c.effort for c in combo) > p.budget or len({c.instance for c in combo}) != len(combo):
                continue
            ids = {c.id for c in combo}
            if any(a in ids and b in ids for a, b in p.incompatible):
                continue
            best = max(best, value(p, [c.id for c in combo]))
    return best


def test_cpsat_beats_greedy_when_greedy_wastes_the_budget():
    p = Problem({"f1": 600, "f2": 450, "f3": 450},
                [cand("A", 6, ["f1"]), cand("B", 5, ["f2"]), cand("C", 5, ["f3"])], 10, [], ["f1", "f2", "f3"])
    assert value(p, solve_greedy(p).selected) == 600
    s = solve_cpsat(p)
    assert s.status == "OPTIMAL" and set(s.selected) == {"B", "C"} and value(p, s.selected) == 900


def test_bundle_covering_many_findings_beats_fixing_one_by_one():
    risks = {"f1": 400, "f2": 400, "f3": 400}
    p = Problem(risks, [cand("X", 3, ["f1", "f2", "f3"]), cand("S1", 2, ["f1"]), cand("S2", 2, ["f2"]), cand("S3", 2, ["f3"])],
                4, [], ["f1", "f2", "f3"])
    assert value(p, solve_finding_first(p).selected) == 800
    assert solve_cpsat(p).selected == ["X"] and solve_greedy(p).selected == ["X"]


def test_one_target_per_package_instance():
    p = Problem({"f1": 500, "f2": 500}, [cand("lo", 1, ["f1"], "pkg"), cand("hi", 2, ["f1", "f2"], "pkg")], 10, [], ["f1", "f2"])
    for solver in (solve_cpsat, solve_greedy, solve_finding_first):
        assert len(solver(p).selected) == 1  # never two target versions for one package instance
    assert solve_cpsat(p).selected == ["hi"] and solve_greedy(p).selected == ["hi"]
    assert solve_finding_first(p).selected == ["lo"]  # the naive baseline takes the cheapest fix for its first finding


def test_incompatible_pairs_are_never_selected_together():
    p = Problem({"f1": 500, "f2": 500}, [cand("a", 1, ["f1"]), cand("b", 1, ["f2"])], 10, [("a", "b")], ["f1", "f2"])
    for solver in (solve_cpsat, solve_greedy, solve_finding_first):
        assert len(solver(p).selected) == 1


def test_zero_budget_and_no_candidates():
    p = Problem({"f1": 500}, [cand("a", 1, ["f1"])], 0, [], ["f1"])
    assert solve_cpsat(p).selected == [] and solve_greedy(p).selected == [] and solve_finding_first(p).selected == []
    empty = Problem({}, [], 5, [], [])
    assert solve_cpsat(empty).selected == [] and solve_cpsat(empty).status == "OPTIMAL"


def test_equal_risk_prefers_the_cheaper_plan():
    p = Problem({"f1": 500}, [cand("exp", 4, ["f1"]), cand("cheap", 1, ["f1"])], 10, [], ["f1"])
    assert solve_cpsat(p).selected == ["cheap"]


def test_runs_are_deterministic():
    cs = [cand(f"c{i}", 1 + i % 3, [f"f{i % 5}", f"f{(i + 1) % 5}"]) for i in range(12)]
    p = Problem({f"f{i}": 300 + 17 * i for i in range(5)}, cs, 5, [], [f"f{i}" for i in range(5)])
    runs = [tuple(sorted(solve_cpsat(p).selected)) for _ in range(3)]
    assert len(set(runs)) == 1
    assert solve_greedy(p).selected == solve_greedy(p).selected


def test_greedy_ties_break_by_stable_id():
    p = Problem({"f1": 500, "f2": 500}, [cand("z", 1, ["f1"]), cand("a", 1, ["f2"])], 1, [], ["f1", "f2"])
    assert solve_greedy(p).selected == ["a"]  # equal ratio, equal value: lowest stable id wins


@pytest.mark.parametrize("seed", range(6))
def test_cpsat_matches_brute_force_on_random_instances(seed):
    import random
    rnd = random.Random(seed)
    fids = [f"f{i}" for i in range(7)]
    cs = [cand(f"c{i}", rnd.randint(1, 6), rnd.sample(fids, rnd.randint(1, 3)), f"inst{rnd.randint(0, 5)}") for i in range(9)]
    p = Problem({f: rnd.randint(100, 900) for f in fids}, cs, rnd.randint(3, 14), [("c0", "c1")] if seed % 2 else [], fids)
    s = solve_cpsat(p)
    assert s.status == "OPTIMAL" and value(p, s.selected) == brute_force(p)
    assert value(p, solve_greedy(p).selected) <= value(p, s.selected)


def test_warm_start_keeps_cpsat_at_least_as_good_as_greedy_even_when_it_times_out():
    import random
    r = random.Random(7)
    fids = [f"f{i}" for i in range(200)]
    cs = [cand(f"c{i}", r.choice([1, 1, 1, 2, 2, 5, 8]), r.sample(fids, r.randint(1, 6)), f"inst{i // 3}") for i in range(150)]
    p = Problem({f: r.randint(100, 980) for f in fids}, cs, 18, [], sorted(fids))
    g = solve_greedy(p)
    s = solve_cpsat(p, time_limit=1, hint=g.selected)
    assert s.status in ("OPTIMAL", "FEASIBLE") and value(p, s.selected) >= value(p, g.selected)
