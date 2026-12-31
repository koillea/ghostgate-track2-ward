"""Stages 2 and 3 of the pipeline: rank suspect logic, then make each suspect fire.

A trojan's trigger is logic that ordinary use never wakes: a compare with a magic
constant, a register bit that is never set. Proving a rule from reset has to find the
whole way to such a trigger at once. Here the way is found one step at a time: make the
most suspect condition true, keep the run that did it, carry on from there with more
ordinary use, and look for the next one. The runs collected this way become ordinary
runs for the rule checks, whose searches start from the states these runs reach.

Nothing here is evidence. A suspect only decides where the effort goes.
"""

from __future__ import annotations

import functools
import json
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from ward.gates import Model, Netlist
from ward.hunt import _vary_one
from ward.localize import sleeping
from ward.sim import Cycle
from ward.task import Task

WIDE = 16  # bits of a constant that make a compare suspect
TRIES = 6  # runs to build on, per target and choice of free inputs
EACH = 20.0  # seconds for one target
STALL = 10  # suspects in a row that would not wake before exploring stops
REST = 1500  # cycles of the original run kept after the waking cycle
AFTER = 16  # cycles to watch for an effect after a suspect wakes
MORE = 3  # ordinary continuations of a run that woke something


@dataclass
class Suspect:
    cell: str
    score: float
    why: str
    lines: tuple[tuple[str, int, int], ...]


@dataclass
class Exploration:
    runs: list[list[Cycle]] = field(default_factory=list)  # new runs, from reset
    fired: dict[str, int] = field(default_factory=dict)  # suspect: cycle it first fired
    effects: set[str] = field(default_factory=set)  # woken suspects that change an output
    suspects: list[Suspect] = field(default_factory=list)
    # For each woken suspect, the cycles the solver changed from the run it built on.
    chosen: list[list[Cycle]] = field(default_factory=list)
    # Each woken suspect's run, from reset to the cycle it woke, and the suspect's lines.
    woke: list[tuple[list[Cycle], tuple[tuple[str, int, int], ...]]] = field(
        default_factory=list)


@functools.cache
def _weights() -> dict[str, float]:
    """Learned from blind sets offline (ward/knowledge.json); they only set the order."""
    raw = json.loads((Path(__file__).parent / "knowledge.json").read_text())
    return {k: float(v) for k, v in raw["weights"].items()}


def rank(net: Netlist, runs: list[list[Cycle]], modules: set[str]) -> list[Suspect]:
    """Suspects, most suspect first. `modules` hold the assets of the policies."""
    weight = _weights()
    asleep = set(sleeping(net, runs))
    found = []
    for name in net.watched:
        cell = net.cells.get(name)
        if cell is None or not cell.spans:
            continue
        score, why = 0.0, []
        if cell.constant >= WIDE:
            score += cell.constant / 8 * weight["equality_with_constant_per_byte"]
            if cell.constant >= 32:
                score *= weight["equality_with_32_bit_constant"]
            why.append(f"checks for a {cell.constant}-bit constant")
        if name in asleep:
            score += weight["never_changes"]
            why.append("never changes in ordinary runs")
        if not score:
            continue
        if any(place.rpartition(".")[2] in modules or any(m in place for m in modules)
               for place in cell.places) or any(m in f for f, _, _ in cell.spans for m in modules):
            score *= weight["near_protected_asset"]
            why.append("near a protected asset")
        found.append(Suspect(name, score, "; ".join(why), cell.spans))
    found.sort(key=lambda s: -s.score)
    return found


def _free_sets(model: Model, task: Task) -> list[set[str]]:
    """Inputs the solver may choose, tried in this order: the data bus, or for a
    serial design, each line on its own."""
    widths: dict[str, int] = {}
    for i in model.inputs:
        if i.name and i.name not in (task.clock, task.reset):
            widths[i.name] = max(widths.get(i.name, 0), i.bit + 1)
    if not widths:
        return []
    widest = max(widths.values())
    if widest > 1:
        return [{n for n, w in widths.items() if w == widest}]
    return [{n} for n in sorted(widths)] + [set(widths)]


def bursty(task: Task, inputs: dict[str, int], length: int, rng: random.Random,
           start: list[Cycle] | None = None) -> list[Cycle]:
    """Inputs that hold their values for stretches, as protocols do: a select line
    stays low for a whole word, a start pulse is short."""
    rows = [dict(r) for r in start] if start else [{task.reset: task.reset_active}]
    names = [n for n in inputs if n not in (task.clock, task.reset)]
    now = {n: 0 for n in names}
    left = {n: 0 for n in names}
    while len(rows) < length:
        for n in names:
            if left[n] <= 0:
                now[n] = rng.getrandbits(inputs[n])
                left[n] = 1 + int(rng.expovariate(1 / rng.choice((1, 4, 16, 48))))
            left[n] -= 1
        rows.append({**now, task.reset: 1 - task.reset_active})
    return rows


def explore(task: Task, net: Netlist, ordinary: list[list[Cycle]], modules: set[str],
            seconds: float, seed: int = 1,
            say: Callable[[str], None] = print) -> Exploration:
    stop = time.monotonic() + seconds
    rng = random.Random(seed)
    inputs = {i.name: 0 for i in net.inputs if i.name}
    for i in net.inputs:
        if i.name:
            inputs[i.name] = max(inputs[i.name], i.bit + 1)
    long = max((len(r) for r in ordinary), default=200)
    pool = [bursty(task, inputs, long, rng) for _ in range(16)]
    result = Exploration(runs=list(pool))
    result.suspects = rank(net, ordinary + pool, modules)
    targets = [s for s in result.suspects if s.score >= 2][:40]
    misses = 0
    for suspect in targets:
        if time.monotonic() > stop:
            break
        if misses >= STALL:
            say(f"explore: {STALL} suspects in a row would not wake; stopping early")
            break
        literal = net.watched[suspect.cell][0]
        model = Model(net.graph, net.inputs, net.latches, literal).reduced()
        # Build on real use first (the public tests load data and start operations), then
        # on runs that woke something, then on bursty runs for serial designs.
        fresh = [r for r in result.runs[len(pool):]][-TRIES:]
        candidates = ordinary[:TRIES] + fresh + pool[:TRIES]
        _, seen = model.simulate(candidates[:64])
        if seen.any():
            continue  # it already wakes in one of these runs
        # The strongest suspects get more time.
        each = EACH * (3 if suspect is targets[0] or suspect.score >= 8 else 1)
        fired = _fire(model, task, candidates, min(stop, time.monotonic() + each))
        if fired is None:
            misses += 1
            continue
        misses = 0
        cycles, source = fired
        result.fired[suspect.cell] = len(cycles) - 1
        # Its effect may come later, when the run it was built on starts or reads out.
        rest = [dict(r) for r in source[len(cycles):len(cycles) + REST]]
        if _changes_outputs(net, suspect.cell, cycles, rest):
            result.effects.add(suspect.cell)
        say(f"explore: woke {suspect.cell.rpartition('/')[2]} ({suspect.why}) "
            f"at cycle {len(cycles) - 1}")
        result.runs.append(cycles)
        result.woke.append((cycles, suspect.lines))
        result.chosen.append([row for i, row in enumerate(cycles)
                              if i >= len(source) or row != source[i]])
        # The rest of the run it was built on: a public test reads out its results.
        result.runs.append(cycles + [dict(r) for r in source[len(cycles):]])
        result.runs += [bursty(task, inputs, len(cycles) + long, rng, cycles)
                        for _ in range(MORE)]
    return result


def _changes_outputs(net: Netlist, cell: str, cycles: list[Cycle],
                     rest: list[Cycle] | None = None) -> bool:
    """Whether the run's outputs or registers differ when the suspect is held at its
    usual value. A woken suspect that changes nothing is dead logic; one that does is a
    strong lead."""
    outputs = [x for name, bits in net.outputs.items() if name.startswith("ward_out_")
               for x in bits]
    literals = net.watched[cell]
    _, seen = net.play([cycles], literals)
    usual = 1 - (int(seen[-1, 0]) & 1)  # it woke in the last cycle
    # Held at its usual value for the whole run; it had that value until the last cycle.
    longer = cycles + (rest or []) + [dict(cycles[-1])] * AFTER
    states, plain = net.play([longer, longer], outputs, [(literals, usual, 0b10)])
    words = np.concatenate([plain[1:], states[1:]], axis=1)
    return bool(((words & 1) != (words >> 1 & 1)).any())


def _fire(model: Model, task: Task, runs: list[list[Cycle]],
          stop: float) -> tuple[list[Cycle], list[Cycle]] | None:
    """A run that wakes the target, and the run it was built on."""
    states, _ = model.simulate(runs[:64])
    for free in _free_sets(model, task):
        for r, run in enumerate(runs[:64]):
            if time.monotonic() > stop:
                return None
            start = [int(word) >> r & 1 for word in states[0]]
            found = _vary_one(model, run, start, free, stop)
            if found:
                return found, run
    return None
