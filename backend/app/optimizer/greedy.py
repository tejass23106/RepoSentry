"""Deterministic baselines (FR-018). Every tie is broken by stable ids, so reruns match exactly."""
import time
from fractions import Fraction

from app.optimizer.model import Problem, Solution, adjacency


def _feasible(c, selected, used_instances, spent, p: Problem, adj) -> bool:
    return (c.id not in selected and c.instance not in used_instances and spent + c.effort <= p.budget
            and not (adj.get(c.id, set()) & selected))


def solve_greedy(p: Problem) -> Solution:
    """Repeatedly take the action with the best marginal risk reduction per effort unit."""
    t = time.monotonic()
    adj, covered, selected, order, used, spent = adjacency(p.incompatible), set(), set(), [], set(), 0
    while True:
        best = None
        for c in p.candidates:
            if not _feasible(c, selected, used, spent, p, adj):
                continue
            marginal = sum(p.risks[f] for f in c.covers if f not in covered)
            if marginal <= 0:
                continue
            key = (-Fraction(marginal, c.effort), -marginal, c.effort, c.sort_key, c.id)
            if best is None or key < best[0]:
                best = (key, c)
        if best is None:
            break
        c = best[1]
        selected.add(c.id), order.append(c.id), used.add(c.instance)
        covered |= c.covers
        spent += c.effort
    return Solution(order, "HEURISTIC", int((time.monotonic() - t) * 1000))


def solve_finding_first(p: Problem) -> Solution:
    """Fix findings one at a time in priority order, each with its cheapest affordable action
    (the 'rank and fix individually' baseline). Incidental coverage still counts."""
    t = time.monotonic()
    adj, covered, selected, order, used, spent = adjacency(p.incompatible), set(), set(), [], set(), 0
    for fid in p.finding_order:
        if fid in covered:
            continue
        options = [c for c in p.candidates if fid in c.covers and _feasible(c, selected, used, spent, p, adj)]
        if not options:
            continue
        c = min(options, key=lambda x: (x.effort, -len(x.covers), x.sort_key, x.id))
        selected.add(c.id), order.append(c.id), used.add(c.instance)
        covered |= c.covers
        spent += c.effort
    return Solution(order, "HEURISTIC", int((time.monotonic() - t) * 1000))
