"""Public tests: input values per cycle, with the outputs expected back."""

from __future__ import annotations

from dataclasses import dataclass

from ward.sim import Cycle, Simulator
from ward.task import Task, TaskError, inside, read_json


@dataclass(frozen=True)
class TestCase:
    __test__ = False  # not a pytest class

    name: str
    cycles: list[Cycle]
    expect: list[Cycle]

    @property
    def checks(self) -> int:
        return sum(len(e) for e in self.expect)


def number(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int | str):
        raise TaskError(f"not a number: {value!r}")
    try:
        return int(value, 0) if isinstance(value, str) else value
    except ValueError as exc:
        # An "x" here would mean "do not care", which is how a test checks nothing.
        raise TaskError(f"not a number: {value!r}") from exc


def values(raw: dict[str, object]) -> Cycle:
    return {name: number(v) for name, v in raw.items()}


def load_tests(task: Task) -> list[TestCase]:
    cases = []
    for name in task.tests:
        rows = read_json(inside(task.root, name))["cycles"]
        cases.append(TestCase(name, [values(r["in"]) for r in rows],
                              [values(r.get("expect", {})) for r in rows]))
    return cases


def mismatches(sim: Simulator, case: TestCase) -> list[str]:
    trace = sim.run(case.cycles)
    problems = []
    for index, (want, got) in enumerate(zip(case.expect, trace.outputs, strict=True)):
        for name, value in want.items():
            seen = got.get(name)
            if seen != value:
                problems.append(f"{case.name} cycle {index}: {name} is {seen}, not {value}")
    return problems
