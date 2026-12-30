"""Can a secret influence a public output? Decided without doubling the whole design.

The question compares two runs that differ only in the secret. Most registers are
equal in both runs, always. We find a set of registers that provably stay equal: assume
all are, drop each one whose next value could differ, and repeat until nothing changes.
If the outputs cannot differ while that set is equal, the secret is safe, forever and
from any starting state. If they might, only the registers outside the set need a second
copy, and the solver searches that much smaller design for a real leak.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import numpy as np
from pysat.solvers import Glucose4

from ward import budget
from ward.design import Design
from ward.gates import Graph, Input, Latch, Model, Netlist, compile_gates
from ward.props import Property, PropertyError, attach
from ward.rules import NoFlow, Rule
from ward.sim import Cycle
from ward.task import Task

NO_SIGNAL = "1'b0"

TOP = "ward_one"
GROUP = 16  # questions asked together
CONFLICTS = 20000  # effort per question before a register is treated as able to differ


def compile_rules(task: Task, design: Design, rules: list[Rule], work: Path,
                  probe: bool = False) -> Netlist:
    """Gates for all the rules at once.

    Only logic that some rule depends on is kept, unless `probe` asks for the whole
    design, with its outputs and with every one-bit decision in sight.
    """
    work.mkdir(parents=True, exist_ok=True)
    plain = [r for r in rules if isinstance(r, Property)]
    files = attach(task, plain, work, gates=True)
    reset = task.in_reset().replace(task.reset, "ward_reset")
    ports = [f"input wire [{w - 1}:0] {n}" for n, w in design.inputs.items()]
    body = [f"  wire [{w - 1}:0] {n};" for n, w in design.outputs.items()]
    # The first cycle is always in reset, and the property counts from the second.
    body += [
        "  reg ward_first = 1'b1;",
        f"  always @(posedge {task.clock}) ward_first <= 1'b0;",
        f"  wire ward_reset = ward_first ? 1'b{task.reset_active} : "
        f"{task.reset if task.has_reset else NO_SIGNAL};",
    ]
    joined = [f".{n}({'ward_reset' if n == task.reset else n})"
              for n in (*design.inputs, *design.outputs)]
    body.append(f"  {task.top} dut ({', '.join(joined)});")

    def show(name: str, width: int, value: str) -> None:
        ports.append(f"output wire [{width - 1}:0] {name}")
        body.append(f"  assign {name} = {value};")

    if probe:
        for name, width in design.outputs.items():
            show(f"ward_out_{name}", width, name)
    for rule in rules:
        if isinstance(rule, Property):
            continue
        for name in rule.secret:
            if name not in design.inputs:
                raise PropertyError(f"{rule.id}: {name} is not an input")
        body += [
            f"  reg ward_kept_{rule.id} = 1'b1;",
            f"  wire ward_ok_{rule.id} = ward_kept_{rule.id} && ({rule.assume});",
            f"  always @(posedge {task.clock}) ward_kept_{rule.id} <= ward_ok_{rule.id};",
        ]
        show(f"ward_steady_{rule.id}", 1, f"ward_ok_{rule.id}")
        show(f"ward_live_{rule.id}", 1, f"ward_ok_{rule.id} && !ward_first && !({reset})")
        show(f"ward_secret_{rule.id}", 1, f"|({rule.secret_when})")
        for k, (name, condition) in enumerate(rule.observe):
            if name not in design.outputs:
                raise PropertyError(f"{rule.id}: {name} is not an output")
            show(f"ward_when{k}_{rule.id}", 1, f"|({condition})")
            show(f"ward_see{k}_{rule.id}", design.outputs[name], name)
    listed = ",\n  ".join(ports)
    text = "\n".join([f"module {TOP} (\n  {listed}\n);", *body, "endmodule", ""])
    (work / "ward_one.sv").write_text(text)
    names = {f.name: n for f, n in zip(files, task.rtl, strict=False)}
    return compile_gates(TOP, [*files, work / "ward_one.sv"],
                         {str(f): names[f.name] for f in files if f.name in names}, work, probe)


def property_model(net: Netlist, props: list[Property], flag: str = "bad") -> Model:
    """The question "can one of these properties fail?", or with "on", "ever apply?"."""
    goal = net.graph.any(x for p in props for x in net.outputs.get(f"ward_{flag}_{p.id}", [0]))
    return Model(net.graph, net.inputs, net.latches, goal).reduced()


def secret_model(net: Netlist, rule: NoFlow) -> Model:
    """The question "is the secret ever present?"."""
    goal = net.graph.both(net.outputs[f"ward_secret_{rule.id}"][0],
                          net.outputs[f"ward_live_{rule.id}"][0])
    return Model(net.graph, net.inputs, net.latches, goal).reduced()


def two_secrets(net: Netlist, rule: NoFlow, runs: list[list[Cycle]],
                seed: int = 1) -> list[list[Cycle]]:
    """Each run again, with different secrets wherever a secret is present."""
    _, present = net.play(runs, net.outputs[f"ward_secret_{rule.id}"])
    rng = random.Random(seed)
    bits = [(i.name, i.bit) for i in net.inputs if i.name in rule.secret]
    others = []
    for r, cycles in enumerate(runs):
        other = [dict(row) for row in cycles]
        for t, row in enumerate(other):
            if int(present[t, 0]) >> r & 1:
                for name, bit in bits:
                    row[name] = row.get(name, 0) ^ rng.getrandbits(1) << bit
        others.append(other)
    return others


def _happen(graph: Graph, given: int, literals: list[int], tries: int = 20,
            near: np.ndarray[Any, np.dtype[np.bool_]] | None = None) -> set[int]:
    """Those of `literals` that are true with `given` for some random values.

    The values are drawn close to `near`, one truth value per node, when it is given.
    """
    rng = np.random.default_rng(1)
    full = np.uint64(2**64 - 1)
    chosen = np.array(literals, np.int64)
    seen = np.zeros(len(literals), np.uint64)
    size = len(graph.left)
    for _ in range(tries):
        values = rng.integers(0, 2**64, size, np.uint64)
        if near is not None:
            # Each bit keeps its value in 7 of 8 runs.
            for _ in range(2):
                values &= rng.integers(0, 2**64, size, np.uint64)
            values[: len(near)] ^= full * near.astype(np.uint64)
        values[0] = 0
        graph.evaluate(values)
        holds = values[given >> 1] ^ full * np.uint64(given & 1)
        seen |= (values[chosen >> 1] ^ full * (chosen & 1).astype(np.uint64)) & holds
    return {x for x, bits in zip(literals, seen, strict=True) if bits}


class Solver:
    """Questions about one graph, translated to clauses as they are needed."""

    def __init__(self, graph: Graph) -> None:
        self.graph = graph
        self.sat = Glucose4(bootstrap_with=[[-1]])
        self.known = {0}
        self.never: set[tuple[int, int]] = set()  # pairs that cannot both be true

    def __enter__(self) -> Solver:
        return self

    def __exit__(self, *error: object) -> None:
        self.sat.delete()

    def name(self, literal: int) -> int:
        """The solver's name for a literal, after giving it the logic behind it."""
        pending = [literal >> 1]
        while pending:
            node = pending.pop()
            if node in self.known:
                continue
            self.known.add(node)
            a, b = self.graph.left[node], self.graph.right[node]
            if a >= 0:
                own, x, y = node + 1, self._plain(a), self._plain(b)
                self.sat.add_clause([-own, x])
                self.sat.add_clause([-own, y])
                self.sat.add_clause([own, -x, -y])
                pending += (a >> 1, b >> 1)
        return self._plain(literal)

    @staticmethod
    def _plain(literal: int) -> int:
        return -(literal // 2 + 1) if literal & 1 else literal // 2 + 1

    def solve(self, literal: int, conflicts: int, given: Iterable[int] = (),
              ) -> Callable[[int], int] | None:
        """If `literal` can be true while all of `given` are, the value of any literal in
        one such case."""
        names = [self.name(x) for x in (literal, *given)]
        self.sat.conf_budget(conflicts)
        if not self.sat.solve_limited(assumptions=names):
            return None
        model = self.sat.get_model()

        def value(other: int) -> int:
            known = self.name(other)
            return int((model[abs(known) - 1] > 0) == (known > 0)) if abs(known) <= len(
                model) else 0

        return value

    def possible(self, given: int, literals: list[int]) -> set[int]:
        """Those of `literals` that can be true while `given` is."""
        found: set[int] = set()
        open_ = [x for x in literals if (given, x) not in self.never]
        groups = [open_[i : i + GROUP] for i in range(0, len(open_), GROUP)]
        while groups:
            group = [x for x in groups.pop() if x not in found]
            if not group:
                continue
            # One question for the whole group: most groups end in a single "none of them".
            names = {x: self.name(x) for x in group}
            assumed = [self.name(given), self.name(self.graph.any(group))]
            self.sat.conf_budget(CONFLICTS)
            answer = self.sat.solve_limited(assumptions=assumed)
            if answer:
                values = self.sat.get_model()
                found |= {x for x, name in names.items()
                          if (values[abs(name) - 1] > 0) == (name > 0)}
                # What makes one register differ often does so for its neighbors.
                if len(open_) > 1:
                    near = np.array(values, np.int64) > 0
                    found |= _happen(self.graph, given, open_, 1, near)
                groups.append(group)
            elif answer is False:
                self.never.update((given, x) for x in group)
            elif len(group) > 1:
                middle = len(group) // 2
                groups += [group[:middle], group[middle:]]
            else:
                found.add(group[0])
        return found


def _met(net: Netlist, rule: NoFlow, runs: list[list[Cycle]]) -> set[int]:
    """Registers that do differ when the secret changes in one of these runs."""
    if not runs:
        return set()
    first, _ = net.play(runs, [])
    second, _ = net.play(two_secrets(net, rule, runs), [])
    return set(np.flatnonzero((first ^ second).any(axis=0)).tolist())


def flow_model(net: Netlist, rule: NoFlow, runs: list[list[Cycle]]) -> Model:
    """The question "can the secret reach an output?"; `bad` is constant when it cannot.

    `runs` only save time: registers seen to differ in them need no solver to say so.
    """
    graph = net.graph
    size = len(graph.left)
    secret, live, steady = (net.outputs[f"ward_{n}_{rule.id}"][0]
                            for n in ("secret", "live", "steady"))
    inputs = list(net.inputs)
    second: dict[int, int] = {}  # node -> literal in the second run, where they can differ
    for i in net.inputs:
        if i.name in rule.secret:
            other = graph.leaf()
            inputs.append(Input(other >> 1, f"{i.name}_ward_b", i.bit))
            second[i.node] = graph.choose(secret, other, 2 * i.node)
    # A cut memory is one unit: its answers match for as long as all it is given does.
    units: list[tuple[tuple[int, ...], tuple[int, ...]]] = [((x.node,),
        (x.next,)) for x in net.latches]
    units += [(m.answers, m.given) for m in net.memories]
    differs = _met(net, rule, runs[:32])
    copies = {net.latches[u].node: graph.leaf() for u in differs}

    def spread() -> dict[int, int]:
        changed = {**second, **copies}
        for node in range(1, size):
            left, right = graph.left[node], graph.right[node]
            if left >= 0 and (left >> 1 in changed or right >> 1 in changed):
                other = graph.both(changed.get(left >> 1, left & ~1) ^ left & 1,
                                   changed.get(right >> 1, right & ~1) ^ right & 1)
                if other != 2 * node:
                    changed[node] = other
        return changed

    def gap(changed: dict[int, int], literals: tuple[int, ...]) -> int:
        return graph.any(graph.differ(x & ~1, changed[x >> 1])
                         for x in literals if x >> 1 in changed)

    with Solver(graph) as solver:
        while True:
            budget.check()
            changed = spread()
            gaps = {u: gap(changed, after) for u, (_, after) in enumerate(units)
                    if u not in differs}
            gaps = {u: g for u, g in gaps.items() if g}
            wanted = sorted(g for g in set(gaps.values()) if (steady, g) not in solver.never)
            # Random values settle the easy ones, and the solver has to show the rest.
            real = _happen(graph, steady, wanted) or solver.possible(steady, wanted)
            new = {u for u, g in gaps.items() if g in real}
            if not new:
                break
            differs |= new
            for u in new:
                for node in units[u][0]:
                    copies[node] = graph.leaf()

        difference: dict[int, int] = {}

        def visible(literal: int) -> int:
            """When the two runs differ here, without logic that is beside the point."""
            pending = [literal >> 1]
            while pending:
                node = pending[-1]
                sides = [x for x in (graph.left[node], graph.right[node])
                         if x >= 0 and x >> 1 in changed]
                if node in difference or node not in changed:
                    pending.pop()
                elif len(sides) != 1 or node >= size:
                    difference[node] = graph.differ(2 * node, changed[node])
                elif sides[0] >> 1 not in difference:
                    pending.append(sides[0] >> 1)
                else:
                    # An AND gate shows its changed side only while the other side is on.
                    inner = difference[sides[0] >> 1]
                    other = graph.left[node] + graph.right[node] - sides[0]
                    if solver.possible(inner, [other ^ 1]):
                        inner = graph.both(inner, other)
                    difference[node] = inner
            return difference.get(literal >> 1, 0)

        seen = graph.any(
            graph.both(net.outputs[f"ward_when{k}_{rule.id}"][0],
                       graph.any(map(visible, net.outputs[f"ward_see{k}_{rule.id}"])))
            for k in range(len(rule.observe)))
        bad = graph.both(live, seen)
        if not solver.possible(live, [bad]):
            bad = 0
    latches = list(net.latches)
    registers = {x.node: x for x in net.latches}
    for node, copy in copies.items():
        if node in registers:
            x = registers[node]
            after = changed.get(x.next >> 1, x.next & ~1) ^ x.next & 1
            latches.append(Latch(copy >> 1, after, x.start, f"{x.name}@b"))
        else:
            inputs.append(Input(copy >> 1, "", 0))
    return Model(graph, inputs, latches, bad).reduced()
