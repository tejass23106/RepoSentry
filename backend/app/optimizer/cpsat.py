"""FR-017: budgeted bundle selection with OR-Tools CP-SAT.
maximize  sum(risk_i * y_i)          then, as a tie-break, minimize total effort
s.t.      sum(effort_j * x_j) <= budget
          y_i <= sum(a_ij * x_j)     (a finding counts only if a selected action resolves it)
          at most one target version per package instance
          incompatible pairs are not both selected"""
import time

from ortools.sat.python import cp_model

from app.optimizer.model import Problem, Solution

_STATUS = {cp_model.OPTIMAL: "OPTIMAL", cp_model.FEASIBLE: "FEASIBLE", cp_model.INFEASIBLE: "INFEASIBLE",
           cp_model.MODEL_INVALID: "ERROR", cp_model.UNKNOWN: "UNKNOWN"}


def solve_cpsat(p: Problem, time_limit: float = 10.0, seed: int = 1, workers: int = 1, hint=None) -> Solution:
    """`hint`: candidate ids of a known feasible plan (the greedy plan) used as the solver's starting point."""
    t = time.monotonic()
    m = cp_model.CpModel()
    x = {c.id: m.new_bool_var(f"x_{i}") for i, c in enumerate(p.candidates)}
    coverable = {f for c in p.candidates for f in c.covers}
    y = {f: m.new_bool_var(f"y_{i}") for i, f in enumerate(sorted(coverable))}
    m.add(sum(c.effort * x[c.id] for c in p.candidates) <= p.budget)
    for f, var in y.items():
        m.add(var <= sum(x[c.id] for c in p.candidates if f in c.covers))
    groups: dict = {}
    for c in p.candidates:
        groups.setdefault(c.instance, []).append(x[c.id])
    for vars_ in groups.values():
        if len(vars_) > 1:
            m.add_at_most_one(vars_)
    for a, b in p.incompatible:
        if a in x and b in x:
            m.add_bool_or([x[a].negated(), x[b].negated()])
    big = sum(c.effort for c in p.candidates) + 1  # risk outranks effort lexicographically
    m.maximize(sum(p.risks[f] * big * var for f, var in y.items()) - sum(c.effort * x[c.id] for c in p.candidates))
    if hint is not None:
        hinted = set(hint)
        covered = {f for c in p.candidates if c.id in hinted for f in c.covers}
        for c in p.candidates:
            m.add_hint(x[c.id], 1 if c.id in hinted else 0)
        for f, var in y.items():
            m.add_hint(var, 1 if f in covered else 0)
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = time_limit
    solver.parameters.random_seed = seed
    solver.parameters.num_workers = workers  # one worker keeps runs reproducible
    solver.parameters.repair_hint = hint is not None
    status = _STATUS.get(solver.solve(m), "ERROR")
    chosen = [c.id for c in p.candidates if status in ("OPTIMAL", "FEASIBLE") and solver.value(x[c.id])]
    return Solution(chosen, status, int((time.monotonic() - t) * 1000))
