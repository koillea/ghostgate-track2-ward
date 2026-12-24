"""Ordinary-looking runs: random inputs shaped like real use of the design."""

from __future__ import annotations

import random
import re
from collections import Counter

from ward.design import Design
from ward.props import blank_comments
from ward.sim import Cycle
from ward.task import Task
from ward.vectors import TestCase

_CONSTANT = re.compile(r"\d*'s?([hdb])([0-9a-fA-F_]+)")


def constants(task: Task) -> list[int]:
    """Numbers written in the source; designs compare inputs with these."""
    found = set()
    for path in task.rtl_paths():
        for base, digits in _CONSTANT.findall(blank_comments(path.read_text(errors="replace"))):
            try:
                found.add(int(digits.replace("_", ""), {"h": 16, "d": 10, "b": 2}[base]))
            except ValueError:
                continue
    return sorted(found)


class Player:
    """Makes runs. The same seed always makes the same runs."""

    def __init__(self, task: Task, design: Design, cases: list[TestCase], seed: int) -> None:
        self.reset, self.active = task.reset, task.reset_active
        self.rng = random.Random(seed)
        self.inputs = {n: w for n, w in design.inputs.items() if n not in (task.clock, task.reset)}
        self.pool = constants(task)
        self.cases = [c.cycles for c in cases if c.cycles]

    def _value(self, name: str, width: int, busy: float, recent: list[int]) -> int:
        rng, top = self.rng, (1 << width) - 1
        if width == 1:
            return int(rng.random() < busy)
        if width <= 4:
            return rng.randint(0, top)
        choice = rng.random()
        if choice < 0.35 and recent:
            return rng.choice(recent) & top  # reuse: log in with the password just set
        if choice < 0.5 and self.pool:
            return rng.choice(self.pool) & top
        if choice < 0.6:
            return rng.choice((0, top, 1))
        return rng.getrandbits(width)

    def _variation(self, length: int) -> list[Cycle]:
        """A public test with other data: the same steps, so the design does real work.

        Small numbers and repeated ones are kept, since they tend to be commands.
        """
        cycles = [dict(c) for c in self.rng.choice(self.cases)][:length]
        wide = [n for n, w in self.inputs.items() if w >= 8]
        seen = Counter((n, row[n]) for row in cycles for n in wide if n in row)
        for row in cycles:
            for n in wide:
                if row.get(n, 0) > 255 and seen[n, row[n]] == 1 and self.rng.random() < 0.7:
                    row[n] = self.rng.getrandbits(self.inputs[n])
        return cycles

    def run(self, length: int) -> list[Cycle]:
        rng = self.rng
        if self.cases and rng.random() < 0.3:
            return self._variation(length)
        cycles: list[Cycle] = [{self.reset: self.active}, {self.reset: self.active}]
        if self.cases and rng.random() < 0.5:
            # Continue from a public test, so that set-up steps have already happened.
            cycles = [dict(c) for c in rng.choice(self.cases)][: max(2, length // 2)]
        busy = {n: rng.choice((0.1, 0.5, 0.9)) for n in self.inputs}
        recent: list[int] = []
        while len(cycles) < length:
            row = {n: self._value(n, w, busy[n], recent) for n, w in self.inputs.items()}
            recent = (recent + [v for n, v in row.items() if self.inputs[n] > 4])[-4:]
            quiet = rng.random() >= 0.005
            row[self.reset] = 1 - self.active if quiet else self.active
            cycles.append(row)
        return cycles
