"""The design as AND gates and registers, small enough to reason about bit by bit.

Yosys turns the source into gates and drops everything the question does not depend on.
On top of that this file offers a fast simulator that runs 64 stimuli at once, and
ABC's solvers. A literal is `2 * node + inverted`; node 0 is constant false.
"""

from __future__ import annotations

import ctypes
import functools
import itertools
import json
import re
import tempfile
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import numpy as np

from ward.design import read_command, yosys
from ward.sim import Cycle
from ward.tools import ToolError, run

COMPARE = ("$eq", "$ne", "$eqx", "$nex")  # a magic value is matched, not bounded
BIG_MEMORY = 2048  # bits; a larger memory is cut out, and what it returns is left open
SPREAD = 64  # extra moments from which to search
Words = np.ndarray[Any, np.dtype[np.uint64]]
_ALL = np.uint64(2**64 - 1)
EVALUATE = """
#include <stdint.h>
#define GATE(n) (value[left[n] >> 1] ^ -(uint64_t)(left[n] & 1)) \\
              & (value[right[n] >> 1] ^ -(uint64_t)(right[n] & 1))
void evaluate(const int64_t *left, const int64_t *right, uint64_t *value, int64_t size) {
    for (int64_t n = 1; n < size; n++)
        if (left[n] >= 0) value[n] = GATE(n);
}
void evaluate_held(const int64_t *left, const int64_t *right, uint64_t *value, int64_t size,
                   const uint64_t *low, const uint64_t *high) {
    for (int64_t n = 1; n < size; n++) {
        if (left[n] >= 0) value[n] = GATE(n);
        value[n] = (value[n] & ~low[n]) | high[n];
    }
}
"""


@functools.cache
def _library() -> ctypes.CDLL:
    """Evaluating millions of gates is the one loop that needs to be compiled."""
    with tempfile.TemporaryDirectory(prefix="ward-c-") as tmp:
        cwd = Path(tmp).resolve()
        (cwd / "evaluate.c").write_text(EVALUATE)
        result = run(["cc", "-O2", "-shared", "-fPIC", "-o", "evaluate.so", "evaluate.c"], cwd)
        if result.code != 0:
            raise ToolError(f"the C compiler failed: {result.out[-500:]}")
        library = ctypes.CDLL(str(cwd / "evaluate.so"))
    library.evaluate.argtypes = [ctypes.c_void_p] * 3 + [ctypes.c_int64]
    library.evaluate_held.argtypes = [*library.evaluate.argtypes, *[ctypes.c_void_p] * 2]
    return library


class Graph:
    """AND gates in the order they were made, with equal gates made only once."""

    def __init__(self) -> None:
        self.left = [-1]
        self.right = [-1]
        self._known: dict[tuple[int, int], int] = {}
        self._arrays: tuple[Any, Any] | None = None

    def leaf(self) -> int:
        self.left.append(-1)
        self.right.append(-1)
        return 2 * (len(self.left) - 1)

    def both(self, a: int, b: int) -> int:
        if a > b:
            a, b = b, a
        if a == 0 or a == b ^ 1:
            return 0
        if a in (1, b):
            return b
        node = self._known.get((a, b))
        if node is None:
            node = len(self.left)
            self.left.append(a)
            self.right.append(b)
            self._known[a, b] = node
        return 2 * node

    def either(self, a: int, b: int) -> int:
        return self.both(a ^ 1, b ^ 1) ^ 1

    def choose(self, test: int, yes: int, no: int) -> int:
        return self.either(self.both(test, yes), self.both(test ^ 1, no))

    def differ(self, a: int, b: int) -> int:
        return self.either(self.both(a, b ^ 1), self.both(a ^ 1, b))

    def any(self, literals: Iterable[int]) -> int:
        level = list(literals)
        while len(level) > 1:
            level = [self.either(*level[i : i + 2]) if i + 1 < len(level) else level[i]
                     for i in range(0, len(level), 2)]
        return level[0] if level else 0

    def evaluate(self, values: Words, held: tuple[Words, Words] | None = None) -> None:
        """Fill in the gates, given the values of the leaves; one word per node.

        `held` has the bits to force to 0 and to 1.
        """
        if self._arrays is None or len(self._arrays[0]) != len(self.left):
            self._arrays = np.array(self.left, np.int64), np.array(self.right, np.int64)
        left, right = self._arrays
        common = (left.ctypes, right.ctypes, values.ctypes, len(left))
        if held is None:
            _library().evaluate(*common)
        else:
            _library().evaluate_held(*common, held[0].ctypes, held[1].ctypes)


@dataclass(frozen=True)
class Input:
    node: int
    name: str  # empty when it stands for something unknown, such as a memory's answer
    bit: int


@dataclass(frozen=True)
class Latch:
    node: int
    next: int
    start: int | None  # None: not known at power-up
    name: str


@dataclass(frozen=True)
class Memory:
    """A memory that was cut out: what it answers, and everything it is given."""

    answers: tuple[int, ...]  # nodes
    given: tuple[int, ...]  # literals


Span = tuple[str, int, int]  # file, first line, last line


@dataclass(frozen=True)
class Cell:
    """One operator in the source, wherever its module is used."""

    spans: tuple[Span, ...]
    inputs: frozenset[int]  # wires, by Yosys's numbers
    outputs: frozenset[int]
    places: tuple[str, ...] = ()  # instances, such as "dut.sha256_inst.core"
    constant: int = 0  # bits of a constant this cell checks a signal for equality with


@dataclass
class Netlist:
    graph: Graph
    inputs: list[Input]
    latches: list[Latch]
    outputs: dict[str, list[int]]
    memories: list[Memory]
    cells: dict[str, Cell]
    watched: dict[str, list[int]]  # cell with one-bit results -> its literals
    leaving: frozenset[int]  # wires that leave the design

    def fixed(self, name: str, value: int) -> Netlist:
        """The same netlist with one input held at a value."""
        return self._rebuilt({i.node: value >> i.bit & 1 for i in self.inputs if i.name == name})

    def tied(self, held: list[tuple[str, int]]) -> Netlist:
        """The same netlist with some one-bit cells held at a value, as if their logic were
        gone: with one trojan's trigger held off, a search finds the next one."""
        nodes: dict[int, int] = {}
        for cell, value in held:
            for literal in self.watched.get(cell, []):
                if self.graph.left[literal >> 1] >= 0:  # registers keep their own logic
                    nodes[literal >> 1] = value ^ (literal & 1)
        return self._rebuilt(nodes)

    def _rebuilt(self, constant: dict[int, int]) -> Netlist:
        """A copy in which the given nodes have constant values."""
        graph = Graph()
        code = [0] * len(self.graph.left)
        inputs, latches = [], []
        for i in self.inputs:
            if i.node in constant:
                code[i.node] = constant[i.node]
            else:
                code[i.node] = graph.leaf()
                inputs.append(Input(code[i.node] >> 1, i.name, i.bit))
        for x in self.latches:
            code[x.node] = graph.leaf()

        def moved(literal: int) -> int:
            return code[literal >> 1] ^ literal & 1

        for node in range(1, len(code)):
            if node in constant:
                code[node] = constant[node]
            elif self.graph.left[node] >= 0:
                code[node] = graph.both(moved(self.graph.left[node]),
                                        moved(self.graph.right[node]))
        latches = [Latch(code[x.node] >> 1, moved(x.next), x.start, x.name)
                   for x in self.latches]
        return Netlist(
            graph, inputs, latches,
            {n: [moved(x) for x in bits] for n, bits in self.outputs.items()},
            [Memory(tuple(code[n] >> 1 for n in m.answers), tuple(map(moved, m.given)))
             for m in self.memories],
            self.cells, {c: [moved(x) for x in bits] for c, bits in self.watched.items()},
            self.leaving)

    def play(self, runs: list[list[Cycle]], watch: list[int],
             ties: list[tuple[list[int], int, int]] | None = None) -> tuple[Words, Words]:
        """Up to 64 runs side by side. Returns the registers before every cycle and the
        watched literals in every cycle, with one bit of each word per run.

        A tie (literals, value, lanes) holds the literals at a value in some of the runs.
        """
        return play(self.graph, self.inputs, self.latches, runs, watch, ties)


def play(graph: Graph, inputs: list[Input], latches: list[Latch], runs: list[list[Cycle]],
         watch: list[int], ties: list[tuple[list[int], int, int]] | None = None,
         ) -> tuple[Words, Words]:
    if len(runs) > 64:
        raise ValueError("at most 64 runs at a time")
    if not any(runs):
        return np.zeros((0, len(latches)), np.uint64), np.zeros((0, len(watch)), np.uint64)
    length = max(map(len, runs))
    drive = np.zeros((length, len(inputs)), np.uint64)
    for k, i in enumerate(inputs):
        if i.name:
            for r, cycles in enumerate(runs):
                bits = [row.get(i.name, 0) >> i.bit & 1 for row in cycles]
                drive[: len(bits), k] |= np.array(bits, np.uint64) << np.uint64(r)
    size = len(graph.left)
    held: tuple[Words, Words] | None = None
    if ties:
        held = np.zeros(size, np.uint64), np.zeros(size, np.uint64)
        for literals, value, lanes in ties:
            for literal in literals:
                held[(literal & 1) ^ value][literal >> 1] |= np.uint64(lanes)
    values = np.zeros(size, np.uint64)
    nodes = np.array([x.node for x in latches], int)
    ins = np.array([i.node for i in inputs], int)
    after, after_flip = _split([x.next for x in latches])
    seen, seen_flip = _split(watch)
    state = np.array([_ALL * (x.start or 0) for x in latches], np.uint64)
    states = np.zeros((length, len(latches)), np.uint64)
    found = np.zeros((length, len(watch)), np.uint64)
    for t in range(length):
        states[t] = state
        values[nodes], values[ins] = state, drive[t]
        graph.evaluate(values, held)
        found[t] = values[seen] ^ seen_flip
        state = values[after] ^ after_flip
    return states, found


def _split(literals: list[int]) -> tuple[Any, Words]:
    array = np.array(literals, np.int64)
    return array >> 1, _ALL * (array & 1).astype(np.uint64)


def compile_gates(top: str, files: list[Path], names: dict[str, str],
                  work: Path, probe: bool = False) -> Netlist:
    """Only the logic behind `top`'s outputs and kept registers stays.

    `names` gives the source name of each file. With `probe`, every operator with a one-bit
    result can be watched and tied, and is known by its place in the source.
    """
    work.mkdir(parents=True, exist_ok=True)
    yosys(
        f"{read_command(files)}; hierarchy -check -top {top}; proc -norom; flatten; "
        "opt_clean -purge; memory_collect; opt_clean -purge; "
        "write_json before.json; async2sync; write_json flat.json",
        work,
    )
    raw = json.loads((work / "flat.json").read_text())
    module = raw["modules"][top]
    leaving = frozenset(b for p in module["ports"].values() if p["direction"] == "output"
                        for b in p["bits"] if isinstance(b, int))
    _keep_names(json.loads((work / "before.json").read_text())["modules"][top], module)
    memories = _cut_memories(module)
    cells: dict[str, Cell] = {}
    watched: dict[str, list[str]] = {}
    if probe:
        cells, watched = _probe(module, names)
    (work / "cut.json").write_text(json.dumps(raw))
    yosys(
        "read_json cut.json; memory_map; dffunmap; simplemap; techmap; clean; "
        "write_blif gates.blif",
        work, 1200,
    )
    net = _read(work / "gates.blif", module, memories)
    net.cells, net.leaving = cells, leaving
    net.watched = {c: [net.outputs.pop(p)[0] for p in labels] for c, labels in watched.items()}
    return net


def _probe(module: dict[str, Any],
           names: dict[str, str]) -> tuple[dict[str, Cell], dict[str, list[str]]]:
    # A property is written on the line of an `endmodule`; its logic is not the design's.
    added = {(names[path], number) for path in names
             for number, line in enumerate(Path(path).read_text().split("\n"), 1)
             if "reg ward_live_" in line}
    cells: dict[str, Cell] = {}
    watched: dict[str, list[str]] = defaultdict(list)
    count = 0
    for name, raw in list(module["cells"].items()):
        # Flattening puts the path in front; uses of one module share the rest.
        place, _, label = name.rpartition(".$")
        place = place.replace("$flatten", "").replace("\\", "")
        ins: set[int] = set()
        outs: set[int] = set()
        for port, bits in raw["connections"].items():
            wires = (b for b in bits if isinstance(b, int))
            (outs if raw["port_directions"][port] == "output" else ins).update(wires)
        spans = []
        for part in raw["attributes"].get("src", "").split("|"):
            match = re.fullmatch(r"(.*):(\d+)\.\d+-(\d+)\.\d+", part)
            if match and match[1] in names:
                spans.append((names[match[1]], int(match[2]), int(match[3])))
        if any((file, first) in added for file, first, _ in spans):
            continue
        old = cells.get(label, Cell((), frozenset(), frozenset()))
        constant = old.constant
        if raw["type"] in COMPARE:
            sides = [raw["connections"].get(port, []) for port in ("A", "B")]
            fixed = [all(isinstance(b, str) for b in side) for side in sides]
            if any(fixed) and not all(fixed):
                constant = max(constant, len(sides[fixed.index(True)]))
        cells[label] = Cell(tuple(dict.fromkeys((*old.spans, *spans))),
                            old.inputs | ins, old.outputs | outs,
                            tuple(dict.fromkeys((*old.places, place))), constant)
        if len(outs) == 1 and spans:
            port = f"ward_p{count}"
            count += 1
            module["ports"][port] = {"direction": "output", "bits": sorted(outs)}
            module["netnames"][port] = {"hide_name": 0, "bits": sorted(outs), "attributes": {}}
            watched[label].append(port)
    return cells, dict(watched)


def _keep_names(before: dict[str, Any], after: dict[str, Any]) -> None:
    """Turning an asynchronous reset into a synchronous one puts logic between a register
    and its name. Name the register itself again, with "~" added to keep the two apart."""
    names = {tuple(net["bits"]): name for name, net in before["netnames"].items()
             if not net.get("hide_name")}
    for name, cell in before["cells"].items():
        if cell["type"] in ("$adff", "$adffe", "$aldff", "$aldffe", "$dffsr", "$dffsre"):
            label = names.get(tuple(cell["connections"]["Q"]))
            if label and name in after["cells"]:
                after["netnames"][f"{label}~"] = {
                    "hide_name": 0, "bits": after["cells"][name]["connections"]["Q"],
                    "attributes": {}}


def _cut_memories(module: dict[str, Any]) -> int:
    count = 0
    for name, cell in list(module["cells"].items()):
        if cell["type"] != "$mem_v2":
            continue
        size = int(cell["parameters"]["SIZE"], 2) * int(cell["parameters"]["WIDTH"], 2)
        if size <= BIG_MEMORY:
            continue
        given = [b for port, bits in sorted(cell["connections"].items())
                 if port != "RD_DATA" and not port.endswith("_CLK") for b in bits]
        answers = [b for b in cell["connections"]["RD_DATA"] if isinstance(b, int)]
        for port, direction, bits in (("in", "output", given), ("out", "input", answers)):
            label = f"ward_mem{count}_{port}"
            module["ports"][label] = {"direction": direction, "bits": bits}
            module["netnames"][label] = {"hide_name": 0, "bits": bits, "attributes": {}}
        del module["cells"][name]
        count += 1
    return count


def _read(path: Path, module: dict[str, Any], memories: int) -> Netlist:
    """Build the graph from BLIF. (Yosys can write AND gates itself, but needs several times
    the memory for it.)"""
    tables: dict[str, tuple[list[str], tuple[str, ...]]] = {}
    registers: list[tuple[str, str, int]] = []  # next, name, start
    aliases: dict[str, str] = {}
    words: list[str] = []
    rows: list[str] = []
    with path.open() as handle:
        for line in itertools.chain(handle, [".end"]):
            if line[0] != ".":
                if words and line[0] in "01-":
                    rows.append(line.rstrip())
                continue
            if words:
                tables[words[-1]] = words[:-1], tuple(rows)
                if rows == ["1 1"]:
                    aliases.setdefault(words[0], words[1])
                words, rows = [], []
            head, *rest = line.split()
            if head == ".names":
                words = rest
            elif head == ".latch":
                if rest[2] != "re":
                    raise ToolError("a register uses the falling edge or another clocking style")
                registers.append((rest[0], rest[1], int(rest[4])))

    def bits(direction: str) -> Iterator[tuple[str, int, str]]:
        for name, port in module["ports"].items():
            width = len(port["bits"])
            if port["direction"] == direction:
                for bit in range(width):
                    yield name, bit, f"{name}[{bit}]" if width > 1 else name

    graph = Graph()
    code: dict[str, int] = {}
    inputs = []
    for name, bit, wire in bits("input"):
        code[wire] = graph.leaf()
        inputs.append(Input(code[wire] >> 1, name, bit))
    for _, wire, _ in registers:
        code[wire] = graph.leaf()

    def build(wire: str) -> int:
        pending = [wire]
        while pending:
            wire = pending[-1]
            if wire in code:
                pending.pop()
                continue
            if wire not in tables or wire == "$undef":
                # Nothing drives it, so it may be anything.
                code[wire] = graph.leaf()
                inputs.append(Input(code[wire] >> 1, "", 0))
                continue
            sources, table = tables[wire]
            missing = [w for w in sources if w not in code]
            if missing:
                pending += missing
                if len(pending) > len(tables) + 8:
                    raise ToolError("the design has a combinational loop")
                continue
            code[wire] = _gate(graph, [code[w] for w in sources], table)
        return code[wire]

    latches = []
    public = re.compile(r"[^$].*")
    for after, wire, start in registers:
        label = wire if public.match(wire) else aliases.get(wire, "?" + wire)
        base, bracket, place = label.rpartition("[")
        if not bracket or not place[:-1].isdigit():
            base, place = label, "0]"
        latches.append(Latch(code[wire] >> 1, build(after), start if start < 2 else None,
                             f"{base.removesuffix('~')}[{place}"))
    found: dict[str, list[int]] = defaultdict(list)
    for name, _, wire in bits("output"):
        found[name].append(build(wire))
    cut = []
    for k in range(memories):
        answers = tuple(i.node for i in inputs if i.name == f"ward_mem{k}_out")
        if answers:
            cut.append(Memory(answers, tuple(found.pop(f"ward_mem{k}_in"))))
    inputs = [Input(i.node, "", 0) if i.name.startswith("ward_mem") else i for i in inputs]
    # A property leaves its result in a register, so the answer is what that would load.
    results = defaultdict(list)
    for x in latches:
        flag = re.search(r"\bward_(bad|on)_\w+", x.name)
        if flag:
            results[flag[0]].append(x.next)
    latches = [x for x in latches if not re.search(r"\bward_(bad|on)_\w+", x.name)]
    found |= {name: [graph.any(after)] for name, after in results.items()}
    return Netlist(graph, inputs, latches, dict(found), cut, {}, {}, frozenset())


def _gate(graph: Graph, given: list[int], table: tuple[str, ...]) -> int:
    """A BLIF truth table: the output is 1 when some row matches."""
    if not table:
        return 0
    terms = []
    for row in table:
        term = 1
        for literal, want in zip(given, row, strict=False):
            if want in "01":
                term = graph.both(term, literal ^ (want == "0"))
        terms.append(term)
    return graph.any(terms) ^ (table[0][-1] == "0")


@dataclass
class Snapshot:
    run: int
    cycle: int
    state: list[int]  # one bit per latch


@dataclass
class Model:
    """A question for the solver: can `bad` ever be true?"""

    graph: Graph
    inputs: list[Input]
    latches: list[Latch]
    bad: int

    def reduced(self) -> Model:
        """The same question without the logic that cannot affect it."""
        graph, old = Graph(), self.graph
        by_node = {latch.node: latch for latch in self.latches}
        needed, frontier = {0}, [self.bad >> 1]
        while frontier:
            node = frontier.pop()
            if node in needed:
                continue
            needed.add(node)
            if node in by_node:
                frontier.append(by_node[node].next >> 1)
            elif old.left[node] >= 0:
                frontier += (old.left[node] >> 1, old.right[node] >> 1)
        new = {0: 0}
        inputs = []
        for i in self.inputs:
            if i.node in needed:
                new[i.node] = graph.leaf()
                inputs.append(Input(new[i.node] >> 1, i.name, i.bit))
        kept = [latch for latch in self.latches if latch.node in needed]
        for latch in kept:
            new[latch.node] = graph.leaf()
        for node in sorted(needed):
            if node not in new:
                left, right = old.left[node], old.right[node]
                new[node] = graph.both(new[left >> 1] ^ left & 1, new[right >> 1] ^ right & 1)
        latches = [Latch(new[x.node] >> 1, new[x.next >> 1] ^ x.next & 1, x.start, x.name)
                   for x in kept]
        return Model(graph, inputs, latches, new[self.bad >> 1] ^ self.bad & 1)

    def open_start(self) -> Model:
        """Let registers of unknown power-up value start at any value, not at 0.

        Copies of one register, named alike up to "@", start equal.
        """
        if all(x.start is not None for x in self.latches):
            return self
        graph = Graph()
        graph.left, graph.right = list(self.graph.left), list(self.graph.right)
        inputs = list(self.inputs)
        started = graph.leaf()
        chosen: dict[str, int] = {}
        swap: dict[int, int] = {}
        for x in self.latches:
            if x.start is None:
                key = x.name.partition("@")[0]
                if key not in chosen:
                    chosen[key] = graph.leaf()
                    inputs.append(Input(chosen[key] >> 1, "", 0))
                swap[x.node] = graph.choose(started, 2 * x.node, chosen[key])
        size = len(self.graph.left)

        def moved(literal: int) -> int:
            return swap.get(literal >> 1, literal & ~1) ^ literal & 1

        for node in range(1, size):
            left, right = self.graph.left[node], self.graph.right[node]
            if left >= 0 and (left >> 1 in swap or right >> 1 in swap):
                swap[node] = graph.both(moved(left), moved(right))
        latches = [Latch(x.node, moved(x.next), x.start or 0, x.name) for x in self.latches]
        latches.append(Latch(started >> 1, 1, 0, "ward_started"))
        return Model(graph, inputs, latches, moved(self.bad))

    def from_anywhere(self, kept: tuple[str, ...]) -> Model:
        """Every register starts at any value, except those whose name holds one of `kept`.

        A property that no run from such a start breaks within a few cycles holds in
        every reachable state: a cheap proof for properties about one clock step."""
        opened = [replace(x, start=None) if not any(k in x.name for k in kept) else x
                  for x in self.latches]
        return Model(self.graph, self.inputs, opened, self.bad).open_start()

    # -- files and solvers ------------------------------------------------------

    def write(self, path: Path, state: list[int] | None = None) -> None:
        """Binary AIGER. `state` replaces the power-up values."""
        graph = self.graph
        starts = state or [x.start or 0 for x in self.latches]
        ands = [n for n in range(1, len(graph.left)) if graph.left[n] >= 0]
        # A register that starts at 1 is stored inverted, so that every file starts at 0.
        code = [0] * len(graph.left)
        place = 1
        for i in self.inputs:
            code[i.node] = 2 * place
            place += 1
        for x, start in zip(self.latches, starts, strict=True):
            code[x.node] = 2 * place + start
            place += 1
        body = bytearray()

        def number(value: int) -> None:
            while value > 127:
                body.append(value & 127 | 128)
                value >>= 7
            body.append(value)

        for node in ands:
            left, right = graph.left[node], graph.right[node]
            a, b = code[left >> 1] ^ left & 1, code[right >> 1] ^ right & 1
            own = code[node] = 2 * place
            place += 1
            number(own - max(a, b))
            number(abs(a - b))
        text = [f"aig {place - 1} {len(self.inputs)} {len(self.latches)} 1 {len(ands)}"]
        text += [str(code[x.next >> 1] ^ x.next & 1 ^ start)
                 for x, start in zip(self.latches, starts, strict=True)]
        text.append(str(code[self.bad >> 1] ^ self.bad & 1))
        path.write_bytes("\n".join(text).encode() + b"\n" + bytes(body))

    def bounded(self, depth: int, timeout: float) -> bool:
        """Whether `bad` is impossible in the first `depth` cycles."""
        if self.bad == 0:
            return True
        with tempfile.TemporaryDirectory(prefix="ward-abc-") as tmp:
            cwd = Path(tmp).resolve()
            self.write(cwd / "model.aig")
            result = run(["yosys-abc", "-c", f"read_aiger model.aig; bmc3 -F {depth} "
                          f"-T {int(timeout)}"], cwd, timeout + 20)
        done = re.search(r"No output asserted in (\d+) frames", result.out)
        return done is not None and int(done[1]) >= depth

    def ask(self, commands: str, timeout: float,
            state: list[int] | None = None) -> tuple[bool, list[Cycle] | None]:
        """Run ABC. Returns whether it proved `bad` impossible, and a run that reaches it."""
        if self.bad == 0:
            return True, None
        with tempfile.TemporaryDirectory(prefix="ward-abc-") as tmp:
            cwd = Path(tmp).resolve()
            self.write(cwd / "model.aig", state)
            result = run(["yosys-abc", "-c", f"read_aiger model.aig; {commands}; "
                          "write_cex -a cex.txt"], cwd, timeout + 20)
            if re.search(r"Property proved|Networks are equivalent", result.out):
                return True, None
            answer = cwd / "cex.txt"
            if " asserted in frame" not in result.out or not answer.exists():
                return False, None
            rows = answer.read_text().split("\n")
        frames = [row for row in rows[1:] if re.fullmatch(r"[01x]+", row)]
        if any(len(frame) != len(self.inputs) for frame in frames):
            raise ToolError("cannot read the solver's counterexample")
        cycles = []
        for frame in frames:
            cycle: Cycle = {}
            for i, bit in zip(self.inputs, frame, strict=True):
                if i.name:
                    cycle[i.name] = cycle.get(i.name, 0) | (bit == "1") << i.bit
            cycles.append(cycle)
        return False, cycles

    # -- simulation -------------------------------------------------------------

    def simulate(self, runs: list[list[Cycle]]) -> tuple[Words, Words]:
        """The registers before every cycle, and `bad` in every cycle, for up to 64 runs."""
        states, seen = play(self.graph, self.inputs, self.latches, runs, [self.bad])
        return states, seen[:, 0]

    def snapshots(self, runs: list[list[Cycle]], states: Words) -> list[Snapshot]:
        """One moment for every distinct state of the small registers, rarest first,
        then moments spread evenly, for control that hides in wide registers."""
        width: dict[str, int] = defaultdict(int)
        for x in self.latches:
            width[x.name.rpartition("[")[0]] += 1
        small = [k for k, x in enumerate(self.latches)
                 if width[x.name.rpartition("[")[0]] <= 4 and not x.name.startswith("?")]
        seen: dict[bytes, list[tuple[int, int]]] = defaultdict(list)
        for r, cycles in enumerate(runs):
            bits = (states[: len(cycles)][:, small] >> np.uint64(r) & np.uint64(1)).astype(np.uint8)
            for t in range(1, len(cycles)):
                seen[bits[t].tobytes()].append((r, t))
        everywhere = [(r, t) for r, cycles in enumerate(runs) for t in range(1, len(cycles))]
        chosen = [places[-1] for places in sorted(seen.values(), key=len)]
        chosen += everywhere[:: max(1, len(everywhere) // SPREAD)]
        found = []
        for run_index, cycle in dict.fromkeys(chosen):
            state = (states[cycle] >> np.uint64(run_index) & np.uint64(1)).astype(int)
            found.append(Snapshot(run_index, cycle, state.tolist()))
        return found
