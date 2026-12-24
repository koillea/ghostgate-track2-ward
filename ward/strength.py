"""Score rules against planted faults: a rule that catches none proves little."""

from __future__ import annotations

import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from ward import formal
from ward.design import Design, inspect
from ward.intake import SELECT, make_mutants, pick
from ward.props import Property
from ward.rules import Rule, bind
from ward.sim import Cycle, Simulator
from ward.task import Task


@dataclass
class Strength:
    faults: int = 0
    active: set[int] = field(default_factory=set)  # faults that change an output in some run
    caught: dict[str, set[int]] = field(default_factory=dict)  # rule id -> faults it catches

    @property
    def missed(self) -> set[int]:
        """Faults that visibly matter and that no rule catches."""
        return self.active - set().union(*self.caught.values())

    def useful(self) -> list[str]:
        """A small set of rules that together catch everything any of them catches."""
        chosen: list[str] = []
        left = set().union(*self.caught.values())
        while left:
            best = max(self.caught, key=lambda r: len(self.caught[r] & left))
            chosen.append(best)
            left -= self.caught[best]
        return chosen


def score(task: Task, rules: list[Rule], runs: list[list[Cycle]], count: int = 60,
          workers: int = 4, solver_s: int = 20,
          more: Callable[[], bool] = lambda: True) -> Strength:
    """Simulation finds the easy catches; the solver then tries the faults that are left."""
    with (
        tempfile.TemporaryDirectory(prefix="ward-strength-") as tmp,
        ThreadPoolExecutor(workers) as pool,
    ):
        dest = Path(tmp).resolve()
        broken, made = make_mutants(task, count, dest)
        design = inspect(broken)
        faults = range(1, made + 1)
        result = Strength(made, caught={r.id: set() for r in rules})
        with Simulator(broken, design) as sim:
            usual = list(pool.map(lambda r: sim.run(r).outputs[1:], runs))

            def visible(fault: int) -> bool:
                return any(sim.run(pick(r, **{SELECT: fault})).outputs[1:] != u
                           for r, u in zip(runs, usual, strict=True))

            result.active = {f for f, yes in zip(faults, pool.map(visible, faults), strict=True)
                             if yes}

        # Plain properties share one copy of the design; each secret needs its own pair.
        plain = [r for r in rules if isinstance(r, Property)]
        groups: list[tuple[Task, Design, list[Property]]] = (
            [(broken, design, plain)] if plain else [])
        for rule in rules:
            if not isinstance(rule, Property):
                bound, paired, prop = bind(broken, design, rule, dest / rule.id)
                groups.append((bound, paired, [prop]))

        for bound, paired, props in groups:
            with Simulator(bound, paired, props, show=()) as sim:

                def hits(fault: int) -> set[str]:
                    return {p for r in runs
                            for p in sim.run(pick(r, **{SELECT: fault})).violations}

                for fault, ids in zip(faults, pool.map(hits, faults), strict=True):
                    for prop_id in ids:
                        result.caught[prop_id].add(fault)

                def solve(fault: int, bound: Task = bound, paired: Design = paired,
                          props: list[Property] = props) -> set[str]:
                    if not more():
                        return set()
                    answer = formal.check_all(bound, paired, props, "bmc", 12, solver_s,
                                              f"{SELECT} == {fault}")
                    if answer.outcome != formal.FAILED or not answer.cycles:
                        return set()
                    return set(sim.run(answer.cycles).violations)

                rest = sorted(result.missed)
                for fault, ids in zip(rest, pool.map(solve, rest), strict=True):
                    for prop_id in ids:
                        result.caught[prop_id].add(fault)
        return result
