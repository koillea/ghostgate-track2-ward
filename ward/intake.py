"""Stage 1: understand the task, and check that its tests are able to fail."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path

from ward.design import Design, inspect, read_command, yosys
from ward.sim import Cycle, Simulator
from ward.task import Task
from ward.tools import ToolError
from ward.vectors import TestCase, load_tests, mismatches


@dataclass
class Intake:
    design: Design
    checks: int
    failures: list[str]
    mutants: int
    caught: int
    problems: list[str] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        return not self.problems


SELECT = "ward_mutant"


def make_mutants(task: Task, count: int, dest: Path, seed: int = 1) -> tuple[Task, int]:
    """One copy of the design holding many small faults, chosen by an extra input.

    Value 0 selects none of them. One copy means one slow build however many faults
    there are. Returns the copy and how many faults it holds.
    """
    width = count.bit_length()
    yosys(
        f"{read_command(task.rtl_paths())}; hierarchy -check -top {task.top}; "
        "proc -norom; opt_clean; "
        f"mutate -list {count} -seed {seed} -ctrl {SELECT} {width} 1 -o list.txt; "
        "script list.txt; write_verilog -noattr -noparallelcase mutants.v",
        dest,
    )
    made = sum(1 for line in (dest / "list.txt").read_text().splitlines() if line.strip())
    return task.with_rtl(task.top, (dest / "mutants.v",)), made


def pick(cycles: list[Cycle], **fixed: int) -> list[Cycle]:
    """The same run with some inputs held at a value throughout."""
    return [{**row, **fixed} for row in cycles]


def _caught(task: Task, cases: list[TestCase], count: int, dest: Path) -> tuple[int, int]:
    """How many faults the tests notice, out of how many were made."""
    broken, made = make_mutants(task, count, dest)
    if made == 0:
        raise ToolError("could not make any mutants")

    def noticed(sim: Simulator, choice: int) -> bool:
        return any(
            mismatches(sim, replace(c, cycles=pick(c.cycles, **{SELECT: choice}))) for c in cases
        )

    with Simulator(broken, inspect(broken)) as sim:
        if noticed(sim, 0):
            raise ToolError("the mutant copy differs from the design with no fault selected")
        return sum(noticed(sim, choice) for choice in range(1, made + 1)), made


def intake(task: Task, mutants: int = 50) -> Intake:
    design = inspect(task)
    problems = []
    for name in (task.clock, task.reset):
        if name not in design.inputs:
            problems.append(f"{name} is not an input of {task.top}")
    for clause in task.clauses:
        problems += [f"{clause.id} names {a}, which the design does not have"
                     for a in clause.assets if a not in design.signals]
    cases = load_tests(task)
    checks = sum(case.checks for case in cases)
    failures: list[str] = []
    if checks == 0:
        problems.append("the public tests check no output values")
    with Simulator(task, design) as sim:
        for case in cases:
            failures += mismatches(sim, case)
    if failures:
        problems.append("the public tests fail on the delivered design")
        return Intake(design, checks, failures, 0, 0, problems)
    with tempfile.TemporaryDirectory(prefix="ward-mutants-") as tmp:
        caught, made = _caught(task, cases, mutants, Path(tmp).resolve())
    if caught == 0 and checks:
        problems.append("the public tests pass on every broken copy of the design")
    return Intake(design, checks, failures, made, caught, problems)
