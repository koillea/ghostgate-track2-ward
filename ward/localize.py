"""Find the lines responsible for a violation."""

from __future__ import annotations

import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ward.intake import pick
from ward.probe import PROBE, TIE, Cell, CellId, Probed
from ward.rules import Rule, bind
from ward.sim import Cycle, Simulator

Lines = set[tuple[str, int]]


def sleeping(probed: Probed, runs: list[list[Cycle]]) -> dict[int, int]:
    """Watched bits that never changed in ordinary runs, with the value they kept."""
    ones = zeros = 0
    everything = (1 << len(probed.paths)) - 1
    with Simulator(probed.task, probed.design, watch=probed.watch(), show=()) as sim:
        for cycles in runs:
            for index, row in enumerate(sim.run(cycles).outputs):
                if index:  # before the first clock edge the registers are random
                    ones |= row[PROBE]
                    zeros |= everything & ~row[PROBE]
    seen: dict[int, set[int]] = defaultdict(set)
    for place, (index, _) in enumerate(probed.paths):
        if ones >> place & 1:
            seen[index].add(1)
        if zeros >> place & 1:
            seen[index].add(0)
    return {index: next(iter(v)) for index, v in sorted(seen.items()) if len(v) == 1}


def causes(probed: Probed, rule: Rule, stimulus: list[Cycle], runs: list[list[Cycle]],
           workers: int = 4) -> list[int]:
    """Watched bits that the violation needs and ordinary use does not.

    Holding such a bit at one value makes the violation go away and changes no register
    or output in any ordinary run. Merely never waking up is too strict a test: a trigger can
    become true at a moment when nothing listens to it.
    """
    with (
        tempfile.TemporaryDirectory(prefix="ward-bind-") as tmp,
        ThreadPoolExecutor(workers) as pool,
    ):
        task, design, prop = bind(probed.task, probed.design, rule, Path(tmp).resolve())
        choices = [(i, value) for i in range(len(probed.watched)) for value in (0, 1)]

        with Simulator(task, design, [prop], show=()) as sim:
            def cured(choice: tuple[int, int]) -> bool:
                held = pick(stimulus, **{TIE: probed.tie(*choice)})
                return prop.id not in sim.run(held).violations

            hopeful = [c for c, ok in zip(choices, pool.map(cured, choices), strict=True) if ok]

        state = "{" + ", ".join(probed.state) + "}" if probed.state else None
        with Simulator(probed.task, probed.design, watch=state) as sim:
            usual = list(pool.map(lambda r: sim.run(r).outputs[1:], runs))

            def harmless(choice: tuple[int, int]) -> bool:
                tie = {TIE: probed.tie(*choice)}
                return all(sim.run(pick(r, **tie)).outputs[1:] == u
                           for r, u in zip(runs, usual, strict=True))

            kept = [c for c, ok in zip(hopeful, pool.map(harmless, hopeful), strict=True) if ok]
        return sorted({index for index, _ in kept})


def _tight(cell: Cell) -> Lines:
    """The cell's own lines; a whole `always` block says nothing about where."""
    if not cell.spans:
        return set()
    shortest = min(last - first for _, first, last in cell.spans)
    if shortest > 3:
        return set()
    return {(file, line) for file, first, last in cell.spans if last - first == shortest
            for line in range(first, last + 1)}


def _only_for(probed: Probed, goals: set[CellId]) -> set[CellId]:
    """`goals`, and all logic whose results are used for nothing else, loops included."""
    readers: dict[tuple[str, int], set[CellId]] = defaultdict(set)
    driver: dict[tuple[str, int], CellId] = {}
    for name, cell in probed.cells.items():
        for bit in cell.inputs:
            readers[name[0], bit].add(name)
        for bit in cell.outputs:
            driver[name[0], bit] = name
    cone, frontier = set(goals), list(goals)
    while frontier:
        name = frontier.pop()
        for bit in probed.cells[name].inputs:
            source = driver.get((name[0], bit))
            if source and source not in cone:
                cone.add(source)
                frontier.append(source)
    while True:
        shared = {
            name for name in cone - goals
            if any((name[0], b) in probed.leaving or not readers[name[0], b] <= cone
                   for b in probed.cells[name].outputs)
        }
        if not shared:
            return cone
        cone -= shared


def locate(probed: Probed, found: list[int]) -> dict[str, list[int]]:
    """Lines of the causes, of logic that only serves them, and of what they switch."""
    goals = {probed.watched[i] for i in found}
    # Keep the ends of the chain; what feeds them is recovered below.
    for goal in sorted(goals):
        if goal in goals:
            goals -= _only_for(probed, {goal}) - {goal}
    chosen = _only_for(probed, goals)
    elsewhere: Lines = set()
    for name, cell in probed.cells.items():
        if name not in chosen:
            elsewhere |= _tight(cell)
    lines: Lines = set()
    for name in chosen:
        # A function used in several places keeps its line numbers in all of them.
        own = _tight(probed.cells[name])
        lines |= own if name in goals else own - elsewhere
    switched = {(m, b) for m, c in goals for b in probed.cells[m, c].outputs}
    for name, cell in probed.cells.items():
        # These come from an `if` or `case` and carry the lines of all of it.
        if name in chosen or name[1].startswith("$procmux"):
            continue
        if any((name[0], b) in switched for b in cell.inputs):
            lines |= _tight(cell)
    by_file: dict[str, list[int]] = defaultdict(list)
    for file, line in sorted(lines):
        by_file[file].append(line)
    return dict(by_file)
