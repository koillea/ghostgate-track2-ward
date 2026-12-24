"""Propose properties without a language model, by watching ordinary runs.

For each register or output that matters to the threat model, look for the simplest
conditions under which it holds its value, resets, or copies another signal. A guess
that ordinary runs support is then given to the solver:

- proven: it describes the design, and is worth keeping if it catches planted faults
- broken: the design has behavior that ordinary runs never show, which is a lead

A mined property says what the design does, not what it should do. So a broken one is
never a reason to quarantine.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from dataclasses import dataclass

from ward.design import Design, Scope
from ward.props import Property
from ward.sim import Cycle, Simulator
from ward.task import Task

SUPPORT = 12  # times a condition must have been seen
PER_TARGET = 6


@dataclass(frozen=True)
class Samples:
    """Values of every signal in one module, over all runs laid end to end."""

    values: dict[str, list[int]]
    follows: list[bool]  # whether the sample before is from the same run


def sample(task: Task, design: Design, scope: Scope, runs: list[list[Cycle]]) -> Samples:
    names = sorted(scope.widths)
    total = sum(scope.widths.values())
    watch = "{" + ", ".join(f"{scope.path}.{n}" for n in names) + "}"
    values: dict[str, list[int]] = {n: [] for n in names}
    follows: list[bool] = []
    with Simulator(task, design, watch=watch, show=()) as sim:
        for cycles in runs:
            for index, row in enumerate(sim.run(cycles).outputs[1:]):
                follows.append(index > 0)
                shift = total
                for name in names:
                    shift -= scope.widths[name]
                    word = row["ward_probe"] >> shift & (1 << scope.widths[name]) - 1
                    values[name].append(word)
    return Samples(values, follows)


def _mask(bits: Iterator[bool]) -> int:
    text = "".join("1" if b else "0" for b in bits)
    return int(text[::-1], 2) if text else 0


def _literals(scope: Scope, samples: Samples, clock: str) -> dict[str, int]:
    """Simple conditions on one signal, each with the samples where it holds."""
    found = {}
    for name, width in scope.widths.items():
        if name == clock or width > 4:
            continue
        column = samples.values[name]
        for value in sorted(set(column)):
            text = f"{name} == {width}'d{value}"
            if width == 1:
                text = name if value else f"!{name}"
            found[text] = _mask(v == value for v in column)
    return found


def _guards(literals: dict[str, int], allowed: int, everything: int) -> list[tuple[str, int]]:
    """Weakest conditions that only hold where `allowed` does, best coverage first."""
    valid: list[tuple[frozenset[str], int]] = []
    names = list(literals)
    for size in (1, 2, 3):
        # Three-way combinations grow fast; keep them to designs where that is cheap.
        if size == 3 and len(names) > 40:
            break
        for combo in itertools.combinations(names, size):
            if any(g <= set(combo) for g, _ in valid):
                continue
            where = everything
            for name in combo:
                where &= literals[name]
            if where & ~allowed == 0 and where.bit_count() >= SUPPORT:
                valid.append((frozenset(combo), where))
    chosen: list[tuple[str, int]] = []
    left = allowed
    while left and len(chosen) < PER_TARGET and valid:
        guard, where = max(valid, key=lambda item: (item[1] & left).bit_count())
        if (where & left).bit_count() < SUPPORT:
            break
        chosen.append((" && ".join(sorted(guard)), where))
        left &= ~where
    return chosen


def mine(task: Task, design: Design, scope: Scope, runs: list[list[Cycle]],
         ) -> list[tuple[Property, int]]:
    """Guesses, each with the number of samples that support it."""
    samples = sample(task, design, scope, runs)
    assets = {a: c.id for c in reversed(task.clauses) for a in c.assets}
    now = _literals(scope, samples, task.clock)
    before = {text: where << 1 for text, where in now.items()}
    size = len(samples.follows)
    follows = _mask(iter(samples.follows))
    found: list[tuple[Property, int]] = []
    targets = sorted((scope.registers | scope.outputs) & set(scope.widths))
    for target in targets:
        # Everything is tied to a clause: the target's own, or that of a nearby asset.
        clause = assets.get(target) or next(
            (assets[n] for n in sorted(scope.widths) if n in assets), None)
        if clause is None:
            continue
        width, column = scope.widths[target], samples.values[target]
        same_width = [n for n, w in scope.widths.items()
                      if w == width and n not in (target, task.clock)]
        zero = f"{width}'d0"
        clocked = target in scope.registers
        options: list[tuple[str, int]] = [(f"{target} == {zero}", _mask(v == 0 for v in column))]
        if width == 1:
            options.append((target, _mask(v == 1 for v in column)))
        if clocked:
            shifted = {n: [0, *samples.values[n][:-1]] for n in (target, *same_width)}
            options += [
                (f"{target} == $past({n})",
                 _mask(a == b for a, b in zip(column, past, strict=True)))
                for n, past in shifted.items()]
            top = (1 << width) - 1
            options.append((
                f"{target} == $past({target}) + {width}'d1",
                _mask(a == (b + 1 & top) for a, b in zip(column, shifted[target], strict=True))))
        else:
            options += [(f"{target} == {n}",
                         _mask(a == b for a, b in
                               zip(column, samples.values[n], strict=True)))
                        for n in same_width]
        everything = follows if clocked else (1 << size) - 1
        seen = 0
        for expect, holds in options:
            literals = before if clocked else now
            for guard, where in _guards(literals, holds & everything, everything):
                if where & ~seen == 0:
                    continue
                seen |= where
                when = f"$past({guard})" if clocked else guard
                name = f"mined_{scope.module}_{len(found)}"
                found.append((Property(name, clause, scope.module, when, expect),
                              where.bit_count()))
    return found
