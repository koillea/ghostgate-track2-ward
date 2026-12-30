"""Find the lines responsible for a violation.

A trojan's trigger is a condition that ordinary runs never meet. So we ask, of every
one-bit decision in the design, whether holding it at one value would have prevented the
violation without changing anything in ordinary use.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import numpy as np

from ward import budget
from ward.gates import Cell, Netlist, Words
from ward.props import Property
from ward.rules import Rule
from ward.sim import Cycle

Lines = set[tuple[str, int]]
Choice = tuple[str, int]  # a cell, and the value to hold it at
LANES = 64


def _by_choice(net: Netlist) -> list[Choice]:
    return [(cell, value) for cell in sorted(net.watched) for value in (0, 1)]


def _values(net: Netlist, runs: list[list[Cycle]]) -> set[Choice]:
    """Every value that a watched cell takes in these runs."""
    cells = sorted(net.watched)
    places = [(c, x) for c in cells for x in net.watched[c]]
    lengths = np.array([len(r) for r in runs])
    _, seen = net.play(runs, [x for _, x in places])
    # From the second cycle on: before that, registers have not been reset.
    live = np.zeros(len(seen), np.uint64)
    for r, length in enumerate(lengths):
        live[1:length] |= np.uint64(1 << r)
    ones = (seen & live[:, None]).any(axis=0)
    zeros = (~seen & live[:, None]).any(axis=0)
    return ({(c, 1) for (c, _), yes in zip(places, ones, strict=True) if yes}
            | {(c, 0) for (c, _), yes in zip(places, zeros, strict=True) if yes})


def sleeping(net: Netlist, runs: list[list[Cycle]]) -> list[str]:
    """Watched cells that never changed in ordinary runs."""
    taken = _values(net, runs[:LANES])
    return [c for c in sorted(net.watched) if not {(c, 0), (c, 1)} <= taken]


def _judge(net: Netlist, rule: Rule,
           stimulus: list[Cycle]) -> tuple[list[list[Cycle]], Callable[[Words], int], list[int]]:
    """The runs one trial needs, what to watch, and how to read off which trials fail."""
    if isinstance(rule, Property):
        def failed(seen: Words) -> int:
            return int(np.bitwise_or.reduce(seen[:, 0]))

        return [stimulus], failed, net.outputs.get(f"ward_bad_{rule.id}", [0])
    first = [{k: v for k, v in row.items() if not k.endswith("_ward_b")} for row in stimulus]
    _, present = net.play([first], net.outputs[f"ward_secret_{rule.id}"])
    second = [
        {**row, **{n: full.get(f"{n}_ward_b", 0) for n in rule.secret}} if on else row
        for row, full, on in zip(first, stimulus, (present[:, 0] & np.uint64(1)).tolist(),
                                 strict=True)]
    watch = list(net.outputs[f"ward_live_{rule.id}"])
    parts = []
    for k in range(len(rule.observe)):
        see = net.outputs[f"ward_see{k}_{rule.id}"]
        parts.append((len(watch), len(see)))
        watch += [*net.outputs[f"ward_when{k}_{rule.id}"], *see]

    def leaked(seen: Words) -> int:
        """The two runs of a trial are neighbors, so shift one onto the other."""
        total = np.zeros(len(seen), np.uint64)
        for start, width in parts:
            see = seen[:, start + 1 : start + 1 + width]
            total |= seen[:, start] & np.bitwise_or.reduce(see ^ see >> np.uint64(1), axis=1)
        return int(np.bitwise_or.reduce(total & seen[:, 0]))

    return [first, second], leaked, watch


def _behind(net: Netlist, literals: list[int]) -> set[int]:
    """Every node that these depend on, now or in an earlier cycle."""
    after = {x.node: x.next for x in net.latches}
    seen: set[int] = set()
    frontier = [x >> 1 for x in literals]
    while frontier:
        node = frontier.pop()
        if node not in seen:
            seen.add(node)
            if node in after:
                frontier.append(after[node] >> 1)
            elif net.graph.left[node] >= 0:
                frontier += (net.graph.left[node] >> 1, net.graph.right[node] >> 1)
    return seen


def causes(net: Netlist, rule: Rule, stimulus: list[Cycle], runs: list[list[Cycle]],
           workers: int = 4) -> list[str]:
    """Watched cells that the violation needs and ordinary use does not."""
    return sorted({cell for cell, _ in held_causes(net, rule, stimulus, runs, workers)})


def held_causes(net: Netlist, rule: Rule, stimulus: list[Cycle], runs: list[list[Cycle]],
                workers: int = 4) -> list[Choice]:
    """Watched cells that the violation needs and ordinary use does not.

    Holding such a cell at one value makes the violation go away and changes no register
    or output in any ordinary run. Merely never waking up is too strict a test: a trigger can
    become true at a moment when nothing listens to it.
    """
    trial, failed, watch = _judge(net, rule, stimulus)
    size = len(trial)
    if not failed(net.play(trial, watch)[1]) & 1:
        return []  # these gates do not show the violation, so they cannot explain it

    # Holding a cell at the only value it takes would change nothing, and neither would
    # holding one that the rule does not depend on.
    taken = _values(net, trial)
    matters = _behind(net, watch)
    choices = [(c, v) for c, v in _by_choice(net) if (c, 1 - v) in taken
               and any(x >> 1 in matters for x in net.watched[c])]
    per_batch = LANES // size

    def cured(batch: list[Choice]) -> list[Choice]:
        budget.check()
        ties = [(net.watched[c], v, (1 << size) - 1 << k * size)
                for k, (c, v) in enumerate(batch)]
        bad = failed(net.play(trial * len(batch), watch, ties)[1])
        return [choice for k, choice in enumerate(batch) if not bad >> k * size & 1]

    outputs = [x for name, bits in net.outputs.items() if name.startswith("ward_out_")
               for x in bits]

    def harmless(some: list[list[Cycle]]) -> tuple[Callable[[list[Choice]], list[Choice]], int]:
        """The test on some of the runs, and how many choices fit in one batch."""
        size, each = len(some), max(1, LANES // len(some))
        usual_state, usual_seen = net.play(some * each, outputs)

        def test(batch: list[Choice]) -> list[Choice]:
            budget.check()
            lanes = (1 << size) - 1
            ties = [(net.watched[c], v, lanes << k * size) for k, (c, v) in enumerate(batch)]
            state, seen = net.play(some * each, outputs, ties)
            # Before the first clock edge the registers are not reset yet.
            changed = int(np.bitwise_or.reduce(state[1:] ^ usual_state[1:], axis=None)
                          | np.bitwise_or.reduce(seen[1:] ^ usual_seen[1:], axis=None))
            return [c for k, c in enumerate(batch) if not changed >> k * size & lanes]

        return test, each

    def sift(test: Callable[[list[Choice]], list[Choice]], step: int,
             items: list[Choice]) -> list[Choice]:
        batches = [items[i : i + step] for i in range(0, len(items), step)]
        with ThreadPoolExecutor(workers) as pool:
            return [c for kept in pool.map(test, batches) for c in kept]

    hopeful = sift(cured, per_batch, choices)
    # Holding a cell at the only value it ever has in ordinary runs is harmless for sure.
    runs = runs[:LANES]
    ordinary = _values(net, runs)
    found = [(c, v) for c, v in hopeful if (c, 1 - v) not in ordinary]
    hopeful = [(c, v) for c, v in hopeful if (c, 1 - v) in ordinary]
    # Most of the others already do harm in one run, so few need all of them.
    for count in sorted({1, min(8, len(runs)), len(runs)}):
        hopeful = sift(*harmless(runs[-count:]), hopeful) if hopeful else []
    return sorted({*found, *hopeful})


def _tight(cell: Cell, files: set[str] | None = None) -> Lines:
    """The cell's own lines; a whole `always` block says nothing about where.

    Yosys merges equal logic of different modules into one cell that carries the lines of
    all of them. Given `files`, the files the other causes point at, only those count.
    """
    spans = cell.spans
    if files and len({file for file, _, _ in spans}) > 1:
        spans = tuple(s for s in spans if s[0] in files) or spans
    if not spans:
        return set()
    shortest = min(last - first for _, first, last in spans)
    if shortest > 3:
        return set()
    return {(file, line) for file, first, last in spans if last - first == shortest
            for line in range(first, last + 1)}


def _only_for(net: Netlist, goals: set[str]) -> set[str]:
    """`goals`, and all logic whose results are used for nothing else, loops included."""
    readers: dict[int, set[str]] = defaultdict(set)
    driver: dict[int, str] = {}
    for name, cell in net.cells.items():
        for bit in cell.inputs:
            readers[bit].add(name)
        for bit in cell.outputs:
            driver[bit] = name
    cone, frontier = set(goals), list(goals)
    while frontier:
        for bit in net.cells[frontier.pop()].inputs:
            source = driver.get(bit)
            if source and source not in cone:
                cone.add(source)
                frontier.append(source)
    while True:
        shared = {
            name for name in cone - goals
            if any(b in net.leaving or not readers[b] <= cone for b in net.cells[name].outputs)
        }
        if not shared:
            return cone
        cone -= shared


def _distinct(net: Netlist, found: list[str]) -> list[str]:
    """Drop copies: equal logic in two modules becomes one gate, so holding either cures.

    Of the copies, keep those in or around an instance that a cause with no copy is in.
    """
    groups: dict[frozenset[int], list[str]] = defaultdict(list)
    for name in found:
        groups[frozenset(net.watched.get(name, []))].append(name)
    anchors = {place for names in groups.values() if len(names) == 1
               for place in net.cells[names[0]].places}

    def near(name: str) -> bool:
        return any(a == p or a.startswith(p + ".") for p in net.cells[name].places
                   for a in anchors)

    kept = []
    for names in groups.values():
        close = [n for n in names if near(n)]
        kept += close if len(names) > 1 and close else names
    return kept


def locate(net: Netlist, found: list[str]) -> dict[str, list[int]]:
    """Lines of the causes, of logic that only serves them, and of what they switch."""
    goals = set(_distinct(net, found))
    # Keep the ends of the chain; what feeds them is recovered below.
    for goal in sorted(goals):
        if goal in goals:
            goals -= _only_for(net, {goal}) - {goal}
    chosen = _only_for(net, goals)
    elsewhere: Lines = set()
    for name, cell in net.cells.items():
        if name not in chosen:
            elsewhere |= _tight(cell)
    files = {span[0] for name in chosen for span in net.cells[name].spans
             if len({f for f, _, _ in net.cells[name].spans}) == 1}
    lines: Lines = set()
    for name in chosen:
        # A function used in several places keeps its line numbers in all of them.
        own = _tight(net.cells[name], files)
        lines |= own if name in goals else own - elsewhere
    switched = {b for c in goals for b in net.cells[c].outputs}
    for name, cell in net.cells.items():
        # These come from an `if` or `case` and carry the lines of all of it.
        if name in chosen or name.startswith(("procmux", "$procmux")):
            continue
        if not switched.isdisjoint(cell.inputs):
            lines |= _tight(cell, files)
    by_file: dict[str, list[int]] = defaultdict(list)
    for file, line in sorted(lines):
        by_file[file].append(line)
    return dict(by_file)
