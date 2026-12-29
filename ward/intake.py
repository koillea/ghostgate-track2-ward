"""Stage 1: understand the task, and check that its tests are able to fail."""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path

from ward.design import Design, inspect, read_command, yosys
from ward.props import MODULE, blank_comments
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


def make_mutants(task: Task, count: int, dest: Path, seed: int = 1,
                 only: list[str] | None = None) -> tuple[Task, int]:
    """One copy of the design holding many small faults, chosen by an extra input.

    Value 0 selects none of them. One copy means one slow build however many faults
    there are. Returns the copy and how many faults it holds. `only` limits the modules.
    """
    width = count.bit_length()
    where = " ".join(only or ())
    # Some faults on memory ports trip an internal check of Yosys; other picks avoid them.
    for attempt in range(3):
        try:
            yosys(
                f"{read_command(task.rtl_paths())}; hierarchy -check -top {task.top}; "
                # Collected memories keep their contents as a parameter, out of reach.
                "proc -norom; opt_clean; memory_collect; "
                f"mutate -list {count} -seed {seed + attempt} -ctrl {SELECT} {width} 1 "
                f"-o list.txt {where}; script list.txt; "
                "write_verilog -noattr -noparallelcase mutants.v",
                dest,
            )
            break
        except ToolError:
            if attempt == 2:
                raise
    _restore(task, dest / "mutants.v")
    made = sum(1 for line in (dest / "list.txt").read_text().splitlines() if line.strip())
    return task.with_rtl(task.top, (dest / "mutants.v",)), made


def _restore(task: Task, written: Path) -> None:
    """Put back the source of every module that holds no fault.

    Yosys spells out lookup tables as long chains of comparisons, which costs gigabytes
    when they are turned into gates again.
    """
    source: dict[str, str] = {}
    for path in task.rtl_paths():
        text = path.read_text(errors="replace")
        if "`define" in text:
            continue  # taken out of its file, a module could lose a macro
        for match in MODULE.finditer(blank_comments(text)):
            source[match[1]] = text[match.start() : match.end()]
    # Small arrays as registers: Yosys wrote every reset of an element as its own write port.
    small = re.compile(r"^(\s*reg \[\d+:0\] \S+ \[\d{1,2}:0\];)", re.M)
    text = small.sub(r"(* mem2reg *)\1", written.read_text())
    kept, position, restored = [], 0, False
    for match in MODULE.finditer(blank_comments(text)):
        if match[1] in source and SELECT not in match[0]:
            kept.append(text[position : match.start()])
            position, restored = match.end(), True
    if not restored:
        written.write_text(text)
    else:
        # All of them, because one may use another that Yosys renamed.
        present = {m[1] for m in MODULE.finditer(blank_comments(text)) if SELECT in m[0]}
        kept += [text[position:], *(body for name, body in source.items() if name not in present)]
        written.write_text("\n".join(kept) + "\n")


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
    for name in (task.clock, *([task.reset] if task.has_reset else [])):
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
