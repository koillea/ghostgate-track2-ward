"""Search for a failure from states that real runs reach.

A trigger is often deep: it only listens after an encryption has finished, say. A solver
that starts at reset has to reason through all of that first. So we play ordinary runs,
stop at one moment for each distinct state of the control logic, and let the solver look
a few cycles ahead from there. What it finds is a complete run: the ordinary part,
then the solver's part.
"""

from __future__ import annotations

import random
import time
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from ward.flow import Solver
from ward.gates import Graph, Model, Snapshot
from ward.sim import Cycle

DEPTHS = ((6, 6), (16, 15))  # cycles ahead, seconds for each moment
LONGEST = 160  # cycles of one run that `vary` reasons about
LARGEST = 2_000_000  # gates `vary` may build for one run
CONFLICTS = 30_000  # solver effort for one cycle of `vary`


def second_secret(model: Model, runs: list[list[Cycle]], seed: int = 1) -> list[list[Cycle]]:
    """Give the second copy of the design secrets of its own."""
    rng = random.Random(seed)
    bits: dict[str, int] = {}
    for i in model.inputs:
        if i.name.endswith("_ward_b"):
            bits[i.name] = max(bits.get(i.name, 0), i.bit + 1)
    return [[{**row, **{n: rng.getrandbits(w) for n, w in bits.items()}} for row in cycles]
            for cycles in runs]


def hunt(model: Model, runs: list[list[Cycle]], seconds: float, workers: int = 4,
         ) -> list[Cycle] | None:
    """A run that makes `bad` true, or None if the time went by without one."""
    stop = time.monotonic() + seconds
    runs = runs[:64]
    states, bad = model.simulate(runs)
    for t in range(len(bad)):
        for r, cycles in enumerate(runs):
            if t < len(cycles) and int(bad[t]) >> r & 1:
                return cycles[: t + 1]
    moments = model.snapshots(runs, states)
    found: list[list[Cycle]] = []
    with ThreadPoolExecutor(workers) as pool:
        for depth, limit in DEPTHS:

            def look(moment: Snapshot, depth: int = depth, limit: int = limit) -> None:
                if found or time.monotonic() > stop:
                    return
                _, cycles = model.ask(f"bmc3 -F {depth} -T {limit}", limit, moment.state)
                if cycles:
                    found.append(runs[moment.run][: moment.cycle] + cycles)

            list(pool.map(look, moments))
            if found:
                return min(found, key=len)
    return None


def vary(model: Model, runs: list[list[Cycle]], seconds: float) -> list[Cycle] | None:
    """Replay real runs, but let the solver choose the data the run carries.

    A trigger that waits for a value deep inside a computation, such as a word of a hash
    after nine rounds, is far out of reach of a solver that must also find out how to
    load the data and start the computation. Here the run does that part: every input
    keeps its value except the widest, the data bus, and the solver only picks the words.
    """
    stop = time.monotonic() + seconds
    widths: dict[str, int] = {}
    for i in model.inputs:
        widths[i.name] = max(widths.get(i.name, 0), i.bit + 1)
    named = {k: w for k, w in widths.items() if k}
    if not named:
        return None
    free = {k for k, w in named.items() if w == max(named.values())}
    states, _ = model.simulate(runs[:64])
    for r, run in enumerate(runs[:64]):
        if time.monotonic() > stop:
            break
        start = [int(word) >> r & 1 for word in states[0]]
        found = _vary_one(model, run, start, free, stop)
        if found:
            return found
    return None


def _vary_one(model: Model, run: list[Cycle], start: list[int], free: set[str],
              stop: float) -> list[Cycle] | None:
    old, new = model.graph, Graph()
    left, right = old.left, old.right
    gates = [k for k in range(1, len(left)) if left[k] >= 0]
    chosen: list[tuple[int, int, str, int]] = []  # literal, cycle, input, bit
    state = start
    with Solver(new) as solver:
        for t, row in enumerate(run[:LONGEST]):
            if time.monotonic() > stop or len(new.left) > LARGEST:
                return None
            value = [0] * len(left)
            for latch, bit in zip(model.latches, state, strict=True):
                value[latch.node] = bit
            for i in model.inputs:
                if i.name in free or not i.name:
                    value[i.node] = new.leaf()
                    chosen.append((value[i.node], t, i.name, i.bit))
                else:
                    value[i.node] = row.get(i.name, 0) >> i.bit & 1
            both = new.both
            for k in gates:
                a, b = left[k], right[k]
                value[k] = both(value[a >> 1] ^ a & 1, value[b >> 1] ^ b & 1)
            state = [value[x.next >> 1] ^ x.next & 1 for x in model.latches]
            bad = value[model.bad >> 1] ^ model.bad & 1
            if bad == 0:
                continue
            values = solver.solve(bad, CONFLICTS)
            if values is not None:
                values = _closest(solver, bad, run, chosen, values, time.monotonic() + 20)
                cycles = [dict(c) for c in run[: t + 1]]
                for literal, at, name, bit in chosen:
                    if name in free:
                        cycles[at][name] = cycles[at].get(name, 0) & ~(1 << bit) | (
                            values(literal) << bit)
                return cycles
    return None


def _closest(solver: Solver, bad: int, run: list[Cycle],
             chosen: list[tuple[int, int, str, int]],
             values: Callable[[int], int], stop: float) -> Callable[[int], int]:
    """Give back the run's own data wherever the failure does not need other data.

    A run that differs from ordinary use in fewer places points more clearly at the cause.
    """
    usual: dict[int, list[int]] = defaultdict(list)  # cycle: literals that keep the data
    for literal, at, name, bit in chosen:
        if name:
            usual[at].append(literal ^ (1 - (run[at].get(name, 0) >> bit & 1)))
    kept: list[int] = []
    for at in sorted(usual, reverse=True):
        if all(values(x) for x in usual[at]):
            kept += usual[at]
            continue
        if time.monotonic() > stop:
            break
        better = solver.solve(bad, CONFLICTS // 10, [*kept, *usual[at]])
        if better is not None:
            kept += usual[at]
            values = better
    return values
