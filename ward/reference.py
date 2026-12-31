"""Check a design's results against reference ciphers, when the spec names standard ones.

Many crypto blocks state their function as a formula over standard ciphers, for example

    ct = Speck64/128_enc( PRESENT-80_enc(pt, kP), kS )  XOR  Trivium_keystream(kT, iv)[63:0]

with a bus map saying where pt, the keys and the result live. No golden model ships, but
the ciphers are standard, so the Ward computes the expected result itself from the local
models in ward/ciphers.py. That turns "matches the reference" into a checkable rule:

1. Read the formula and the bus map from the spec and threat model.
2. Calibrate: standards do not fix how bits and words are packed, so run the design on
   random inputs and pick the packing under which every result matches the reference.
   No packing matching at all means the check cannot be trusted, and nothing is claimed.
3. Check runs that a trojan would hide from: each wide constant the design compares
   against, written into a field of its width (a trigger), and several encryptions back to
   back without reset (a trigger that counts runs). A result that differs from the
   reference is a break of the stated rule, with the bus run as its witness.

Replay recomputes everything from the design files, the spec and the cipher models; it
trusts nothing the package says about expected values.
"""

from __future__ import annotations

import itertools
import random
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ward.ciphers import BLOCK, STREAM, family
from ward.design import Design, Register
from ward.sim import Cycle, Simulator
from ward.task import Task

M32 = 0xFFFFFFFF
KIND = "equivalence"
REPEAT = 48  # back-to-back runs with the same inputs (bombs can wait many runs)
MIXED = 16  # back-to-back runs with different inputs
SINGLE = 4  # random runs from reset, besides calibration
CALIBRATE = 3  # runs from reset used to find the packing
WIDE = 48  # narrower constants are too common to be trigger values
MAX_CONSTANTS = 24
SEED = 7  # calibration must pick the same packing in the run and in replay


class SpecError(ValueError):
    """The spec does not say enough to compute a reference result."""


# -- reading the spec ------------------------------------------------------------------

Expr = tuple[Any, ...]  # ("num", v) ("var", n) ("call", family, [args]) ("xor", a, b)
#                         ("slice", e, hi, lo)

_TOKEN = re.compile(
    r"\s*(?:(?P<num>0x[0-9a-fA-F_]+|\d+'[hH][0-9a-fA-F_]+|\d+(?![A-Za-z_]))"
    r"|(?P<id>[A-Za-z][A-Za-z0-9_]*(?:[-/]\d+)*(?:_[A-Za-z0-9_]+)?)"
    r"|(?P<op>==|\^|⊕|[()\[\],:=]))")


def _tokens(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        if not match or match.end() == pos:
            out.append(("other", text[pos]))
            pos += 1
            continue
        kind = match.lastgroup or "other"
        value = match.group(kind)
        if kind == "id" and value.upper() == "XOR":
            kind, value = "op", "^"
        out.append((kind, "^" if value == "⊕" else value))
        pos = match.end()
    return [t for t in out if not (t[0] == "other" and t[1].isspace())]


def _number(text: str) -> int:
    text = text.replace("_", "")
    if "'" in text:
        return int(text.split("'")[1][1:], 16)
    return int(text, 0)


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]], start: int) -> None:
        self.toks, self.i = tokens, start

    def peek(self) -> tuple[str, str]:
        return self.toks[self.i] if self.i < len(self.toks) else ("end", "")

    def take(self, value: str) -> None:
        if self.peek()[1] != value:
            raise SpecError(f"expected {value!r}")
        self.i += 1

    def expr(self) -> Expr:
        left = self.term()
        while self.peek() == ("op", "^"):
            self.i += 1
            left = ("xor", left, self.term())
        return left

    def term(self) -> Expr:
        node = self.primary()
        while self.peek() == ("op", "["):
            self.i += 1
            kind, hi = self.peek()
            if kind != "num":
                raise SpecError("slice without numbers")
            self.i += 1
            self.take(":")
            kind, lo = self.peek()
            if kind != "num":
                raise SpecError("slice without numbers")
            self.i += 1
            self.take("]")
            node = ("slice", node, _number(hi), _number(lo))
        return node

    def primary(self) -> Expr:
        kind, value = self.peek()
        if kind == "num":
            self.i += 1
            return ("num", _number(value))
        if kind == "id":
            self.i += 1
            if self.peek() == ("op", "("):
                name = family(value)
                if not name:
                    raise SpecError(f"unknown function {value}")
                self.i += 1
                args = [self.expr()]
                while self.peek() == ("op", ","):
                    self.i += 1
                    args.append(self.expr())
                self.take(")")
                return ("call", name, args)
            return ("var", value)
        if (kind, value) == ("op", "("):
            self.i += 1
            inner = self.expr()
            self.take(")")
            return inner
        raise SpecError(f"unexpected {value!r}")


def _meaningful(node: Expr) -> bool:
    if node[0] == "num" or node[0] == "call":
        return True
    if node[0] == "xor":
        return True
    if node[0] == "slice":
        return _meaningful(node[1])
    return False


def assignments(text: str) -> dict[str, Expr]:
    """Every `name = expression` in the text whose expression uses a cipher or a number."""
    toks = _tokens(text)
    found: dict[str, Expr] = {}
    i = 0
    while i < len(toks) - 2:
        if toks[i][0] == "id" and toks[i + 1] == ("op", "="):
            parser = _Parser(toks, i + 2)
            try:
                node = parser.expr()
            except SpecError:
                i += 1
                continue
            if _meaningful(node):
                found.setdefault(toks[i][1], node)
                i = parser.i
                continue
        i += 1
    return found


def _free(node: Expr) -> set[str]:
    if node[0] == "var":
        return {node[1]}
    if node[0] == "num":
        return set()
    if node[0] == "call":
        return set().union(*(_free(a) for a in node[2]))
    if node[0] == "xor":
        return _free(node[1]) | _free(node[2])
    return _free(node[1])


def _families(node: Expr) -> set[str]:
    if node[0] == "call":
        return {node[1]} | set().union(*(_families(a) for a in node[2]))
    if node[0] == "xor":
        return _families(node[1]) | _families(node[2])
    if node[0] == "slice":
        return _families(node[1])
    return set()


@dataclass(frozen=True)
class Field:
    name: str
    low: int  # first register index
    count: int  # 32-bit words
    width: int
    access: str


@dataclass(frozen=True)
class Spec:
    rule: str
    clause: str
    assigns: dict[str, Expr]
    fields: dict[str, Field]  # by formula variable
    result: Field
    output: str  # the formula variable read back as the result
    ctrl: int
    start_bit: int
    done_bit: int
    shift: int
    we: str
    addr: str
    wdata: str
    rdata: str
    repeatable: bool  # the spec promises the same result on back-to-back runs

    def families(self) -> set[str]:
        return set().union(*(_families(e) for e in self.assigns.values()))


_ROW = re.compile(r"^\|\s*([^|]+?)\s*\|\s*(0x[0-9a-fA-F]+)(?:\s*-\s*(0x[0-9a-fA-F]+))?\s*\|"
                  r"\s*([rwRW/]+)\s*\|([^|]*)\|", re.M)


def _plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def equivalence_rules(task: Task) -> list[tuple[str, str]]:
    """(rule id, clause id) of each stated rule that asks for equivalence to a reference."""
    return [(str(raw.get("id", c.id)), c.id) for c in task.clauses for raw in c.rules
            if raw.get("kind") == KIND]


def spec_text(task: Task) -> str:
    texts = [p.read_text(errors="replace") for p in sorted(task.root.glob("*.md"))]
    return "\n".join(texts)


def read_spec(task: Task, design: Design, rule: str, clause: str) -> Spec:
    text = spec_text(task)
    blocks = "\n".join(re.findall(r"```[^\n]*\n(.*?)```", text, re.S))
    stated = "\n".join(str(c.text) for c in task.clauses if c.id == clause)
    found = assignments(blocks)
    for name, node in {**assignments(stated), **assignments(text)}.items():
        found.setdefault(name, node)
    # Constants named in prose ("CONST_P = 1") are assignments of numbers.
    if not any(e[0] != "num" for e in found.values()):
        raise SpecError("the spec states no formula over standard ciphers")
    fields: dict[str, Field] = {}
    ctrl = None
    start_bit = done_bit = 0
    for name, low, high, access, meaning in _ROW.findall(text):
        lo = int(low, 16)
        count = int(high, 16) - lo + 1 if high else 1
        bits = re.search(r"(\d+)-bit", meaning)
        width = int(bits[1]) if bits else 32 * count
        if "start" in meaning.lower() or "ctrl" in name.lower():
            ctrl = lo
            got = re.search(r"bit(\d+)\s*=\s*start", meaning)
            start_bit = int(got[1]) if got else 0
            flags = re.search(r"\{([^}]*)\}", meaning)
            if flags and "done" in flags[1]:
                names = [n.strip() for n in flags[1].split(",")]
                done_bit = len(names) - 1 - names.index("done")
            continue
        fields[_plain(name)] = Field(name.strip(), lo, count, width, access.lower())
    if ctrl is None or not fields:
        raise SpecError("the spec has no bus map with a start register")
    used = set().union(*(_free(e) for e in found.values()))
    outputs = [n for n, e in found.items() if n not in used and e[0] != "num"]
    readable = [f for f in fields.values() if "r" in f.access and "w" not in f.access]
    if len(outputs) != 1 or len(readable) != 1:
        raise SpecError(f"cannot tell the result apart: formula outputs {outputs}, "
                        f"readable registers {[f.name for f in readable]}")
    by_var: dict[str, Field] = {}
    for var in used - set(found):
        match = fields.get(_plain(var))
        if not match or "w" not in match.access:
            raise SpecError(f"{var} is not a register the bus can write")
        by_var[var] = match
    port = _ports(design)
    shifted = re.search(rf"{port['addr']}\s*\[(\d+):(\d+)\]\s*=\s*register index", text)
    return Spec(rule, clause, found, by_var, readable[0], outputs[0], ctrl, start_bit, done_bit,
                int(shifted[2]) if shifted else 0, port["we"], port["addr"], port["wdata"],
                port["rdata"], bool(REPEATABLE.search(text + "\n" + stated)))


REPEATABLE = re.compile(r"back-to-back|every (?:run|encryption)|stateless|without reset", re.I)


def _ports(design: Design) -> dict[str, str]:
    def one(names: list[str], what: str) -> str:
        if len(names) != 1:
            raise SpecError(f"cannot tell which port is the bus's {what}: {names}")
        return names[0]
    ins, outs = design.inputs, design.outputs
    return {
        "we": one([n for n in ins if re.search(r"(^|_)(we|wr|write)(_|$)", n.lower())
                   and ins[n] == 1], "write enable"),
        "addr": one([n for n in ins if "addr" in n.lower()], "address"),
        "wdata": one([n for n in ins if "wdata" in n.lower()], "write data"),
        "rdata": one([n for n in outs if "rdata" in n.lower()], "read data"),
    }


# -- packing and evaluation ------------------------------------------------------------

Packing = tuple[tuple[str, int], ...]  # ("words", 0|1), (family, variant), (family+"<>", 0|1)


def packings(spec: Spec) -> Iterator[dict[str, int]]:
    axes: list[tuple[str, int]] = [("words", 2)]
    for name in sorted(spec.families()):
        if name in BLOCK:
            _, widths, _, variants = BLOCK[name]
            axes.append((name, variants))
            if widths[0] == widths[1]:
                axes.append((name + "<>", 2))  # which argument is the key is not obvious
        else:
            axes.append((name, STREAM[name][2]))
    for combo in itertools.product(*(range(n) for _, n in axes)):
        yield {name: value for (name, _), value in zip(axes, combo, strict=True)}


def evaluate(spec: Spec, env: dict[str, int], pack: dict[str, int]) -> int:
    memo: dict[str, int] = {}

    def value(node: Expr, bits: int | None = None) -> int:
        kind = node[0]
        if kind == "num":
            return int(node[1])
        if kind == "var":
            name = node[1]
            if name in env:
                return env[name]
            if name not in memo:
                if name not in spec.assigns:
                    raise SpecError(f"{name} is never given")
                memo[name] = value(spec.assigns[name])
            return memo[name]
        if kind == "xor":
            return value(node[1]) ^ value(node[2])
        if kind == "slice":
            hi, lo = int(node[2]), int(node[3])
            return (value(node[1], hi + 1) >> lo) & ((1 << (hi - lo + 1)) - 1)
        name, args = node[1], [value(a) for a in node[2]]
        if name in BLOCK:
            model, widths, _, _ = BLOCK[name]
            if len(args) != 2:
                raise SpecError(f"{name} takes two arguments")
            if pack.get(name + "<>"):
                args.reverse()
            return model(args[0] & ((1 << widths[0]) - 1), args[1] & ((1 << widths[1]) - 1),
                         pack[name])
        stream, widths, _ = STREAM[name]
        return stream(args[0] & ((1 << widths[0]) - 1), args[1] & ((1 << widths[1]) - 1),
                      bits or 64, pack[name])

    return value(spec.assigns[spec.output]) & ((1 << spec.result.width) - 1)


def words_to_value(words: list[int], width: int, high_first: int) -> int:
    ordered = list(reversed(words)) if high_first else words
    return sum(w << (32 * i) for i, w in enumerate(ordered)) & ((1 << width) - 1)


def value_to_words(value: int, count: int, high_first: int) -> list[int]:
    words = [(value >> (32 * i)) & M32 for i in range(count)]
    return list(reversed(words)) if high_first else words


# -- bus runs --------------------------------------------------------------------------

@dataclass
class Run:
    words: dict[str, list[int]]  # formula variable -> words written
    start: int = 0  # cycle of the start write
    reads: list[int] = field(default_factory=list)  # cycle to sample each result word


def _idle(task: Task, spec: Spec) -> Cycle:
    return {task.reset: 1 - task.reset_active, spec.we: 0, spec.addr: spec.ctrl << spec.shift}


def schedule(task: Task, spec: Spec, runs: list[Run], wait: int) -> list[Cycle]:
    """Reset, then each run: write its fields, start, wait, read the result twice over."""
    cycles: list[Cycle] = [{task.reset: task.reset_active, spec.we: 0}] * 3
    for run in runs:
        for var, f in spec.fields.items():
            for k, word in enumerate(run.words[var]):
                cycles.append({task.reset: 1 - task.reset_active, spec.we: 1,
                               spec.addr: (f.low + k) << spec.shift, spec.wdata: word})
        run.start = len(cycles)
        cycles.append({task.reset: 1 - task.reset_active, spec.we: 1,
                       spec.addr: spec.ctrl << spec.shift, spec.wdata: 1 << spec.start_bit})
        cycles += [_idle(task, spec)] * wait
        run.reads = []
        for k in range(spec.result.count):
            read = {**_idle(task, spec), spec.addr: (spec.result.low + k) << spec.shift}
            cycles += [read] * 3  # sampled in the middle: right for a direct or a held read
            run.reads.append(len(cycles) - 2)
    return [*cycles, _idle(task, spec)]


def random_run(spec: Spec, rng: random.Random) -> Run:
    return Run({v: [rng.getrandbits(32) for _ in range(f.count)] for v, f in spec.fields.items()})


def observed(spec: Spec, outputs: list[Cycle], run: Run, high_first: int) -> int:
    words = [outputs[c].get(spec.rdata, 0) & M32 for c in run.reads]
    return words_to_value(words, spec.result.width, high_first)


def inputs_of(spec: Spec, run: Run, high_first: int) -> dict[str, int]:
    return {v: words_to_value(run.words[v], spec.fields[v].width, high_first)
            for v in spec.fields}


@dataclass
class Calibration:
    pack: dict[str, int]
    wait: int
    latency: int


def latency(spec: Spec, outputs: list[Cycle], start: int, limit: int) -> int | None:
    seen_low = False
    for c in range(start + 1, min(start + limit, len(outputs))):
        done = outputs[c].get(spec.rdata, 0) >> spec.done_bit & 1
        if not done:
            seen_low = True
        elif seen_low:
            return c - start
    return None


def calibrate(task: Task, spec: Spec, sim: Simulator,
              say: Callable[[str], None] = lambda _: None) -> Calibration:
    rng = random.Random(SEED)
    probe = random_run(spec, rng)
    took = None
    for limit in (4000, 40000):
        cycles = schedule(task, spec, [probe], limit)
        took = latency(spec, sim.run(cycles).outputs, probe.start, limit)
        if took:
            break
    if not took:
        raise SpecError("the design never reports done")
    wait = took + max(32, took // 4)
    runs = [random_run(spec, rng) for _ in range(CALIBRATE)]
    results = []
    for run in runs:  # each from reset: the public behaviour a trojan keeps intact
        outputs = sim.run(schedule(task, spec, [run], wait)).outputs
        results.append((run, outputs))
    match = next((pack for pack in packings(spec)
                  if all(evaluate(spec, inputs_of(spec, run, pack["words"]), pack)
                         == observed(spec, outputs, run, pack["words"])
                         for run, outputs in results)), None)
    if match is None:
        raise SpecError("no packing of the reference ciphers reproduces the design's results "
                        "on random inputs, so the formula or bus map is misread (or every "
                        "result is tampered with)")
    say(f"reference: calibrated on {CALIBRATE} random runs; a run takes {took} cycles")
    return Calibration(match, wait, took)


# -- what to try -----------------------------------------------------------------------

_LITERAL = re.compile(r"(\d+)\s*'\s*[hH]\s*([0-9a-fA-F_]+)")
_PARAM = re.compile(r"\b(?:localparam|parameter)\b[^;]*?\b(\w+)\s*=\s*(\d+\s*'\s*[hH]\s*"
                    r"[0-9a-fA-F_]+)")


@dataclass(frozen=True)
class Constant:
    value: int
    width: int
    file: str
    line: int
    name: str  # a parameter's name, or "" for a bare literal


def constants(task: Task) -> list[Constant]:
    found: dict[tuple[int, int], Constant] = {}
    for name, path in zip(task.rtl, task.rtl_paths(), strict=False):
        text = re.sub(r"//[^\n]*", "", path.read_text(errors="replace"))
        params = {m[2]: m[1] for m in _PARAM.finditer(text)}
        for number, line in enumerate(text.splitlines(), 1):
            for match in _LITERAL.finditer(line):
                width = int(match[1])
                if width < WIDE:
                    continue
                value = int(match[2].replace("_", ""), 16)
                literal = match[0]
                label = next((p for lit, p in params.items()
                              if re.sub(r"\s", "", lit) == re.sub(r"\s", "", literal)), "")
                found.setdefault((value, width), Constant(value, width, name, number, label))
    return list(found.values())[:MAX_CONSTANTS]


def placements(spec: Spec, constant: Constant) -> list[str]:
    exact = [v for v, f in spec.fields.items() if f.width == constant.width]
    return exact or [v for v, f in spec.fields.items() if f.width >= constant.width]


def where(task: Task, constant: Constant) -> dict[str, list[int]]:
    """The compare against a trigger value and the lines that use its outcome."""
    path = dict(zip(task.rtl, task.rtl_paths(), strict=False))[constant.file]
    lines = path.read_text(errors="replace").splitlines()
    marks = {constant.line}
    token = constant.name
    users = [i for i, t in enumerate(lines, 1) if token and re.search(rf"\b{token}\b", t)]
    marks |= set(users)
    for number in list(marks):
        text = lines[number - 1]
        target = re.match(r"\s*(?:assign\s+)?(?:wire\s+(?:\[[^\]]*\]\s*)?)?(\w+)\s*(?:<=|=)",
                          text)
        if target and target[1] not in ("localparam", "parameter"):
            marks |= {i for i, t in enumerate(lines, 1) if re.search(rf"\b{target[1]}\b", t)}
    return {constant.file: sorted(marks)[:16]}


# -- the check ---------------------------------------------------------------------------

@dataclass
class Mismatch:
    runs: list[Run]  # the witness runs, from reset
    which: int  # index of the run whose result is wrong
    expected: int
    got: int
    why: str
    location: dict[str, list[int]]


def _check(task: Task, spec: Spec, sim: Simulator, cal: Calibration, runs: list[Run],
           seed: int = 1) -> tuple[list[Cycle], int | None, int, int]:
    """The schedule, and the first run whose result differs from the reference."""
    cycles = schedule(task, spec, runs, cal.wait)
    outputs = sim.run(cycles, seed).outputs
    high = cal.pack["words"]
    for index, run in enumerate(runs):
        want = evaluate(spec, inputs_of(spec, run, high), cal.pack)
        got = observed(spec, outputs, run, high)
        if want != got:
            return cycles, index, want, got
    return cycles, None, 0, 0


def woken_runs(task: Task, spec: Spec, cycles: list[Cycle]) -> list[Run]:
    """The field values a solver-made run holds: at each start it writes, and at its end.
    Where the solver woke a compare on a value computed from several input words (a
    relation, not one constant), these values satisfy it."""
    found = decode(task, spec, cycles)
    # The registers as the woken compare saw them (a write in the last cycle lands after
    # it), and as the run leaves them.
    regs: dict[int, int] = {}
    seen: dict[int, int] = {}
    for cycle in cycles:
        seen = dict(regs)
        if cycle.get(task.reset, 0) == task.reset_active:
            regs = {}
        elif cycle.get(spec.we, 0):
            regs[cycle.get(spec.addr, 0) >> spec.shift] = cycle.get(spec.wdata, 0) & M32
    for state in (seen, regs):
        found.append(Run({v: [state.get(f.low + k, 0) for k in range(f.count)]
                          for v, f in spec.fields.items()}))
    unique: list[Run] = []
    for run in found:
        if all(run.words != u.words for u in unique):
            unique.append(Run(dict(run.words)))
    return unique


def _all_bad(task: Task, spec: Spec, sim: Simulator, cal: Calibration,
             runs: list[Run]) -> list[tuple[int, int, int]]:
    """Every run whose result differs from the reference: (index, expected, got)."""
    cycles = schedule(task, spec, runs, cal.wait)
    outputs = sim.run(cycles, 1).outputs
    high = cal.pack["words"]
    bad = []
    for index, run in enumerate(runs):
        want = evaluate(spec, inputs_of(spec, run, high), cal.pack)
        got = observed(spec, outputs, run, high)
        if want != got:
            bad.append((index, want, got))
    return bad


def search(task: Task, design: Design, spec: Spec, sim: Simulator, cal: Calibration,
           more: Callable[[], bool], say: Callable[[str], None],
           woke: list[tuple[list[Cycle], tuple[tuple[str, int, int], ...]]] | None = None
           ) -> tuple[list[Mismatch], int]:
    rng = random.Random(SEED + 1)
    high = cal.pack["words"]
    found: list[Mismatch] = []
    checked = 0

    def with_value(base: Run, var: str, value: int) -> Run:
        words = dict(base.words)
        words[var] = value_to_words(value, spec.fields[var].count, high)
        return Run(words)

    # Plain random runs: a result tampered with for many inputs shows up here.
    for _ in range(SINGLE):
        if not more():
            break
        run = random_run(spec, rng)
        _, bad, want, got = _check(task, spec, sim, cal, [run])
        checked += 1
        if bad is not None:
            say(f"reference: a random run gives 0x{got:x}, the reference gives 0x{want:x}")
            found.append(Mismatch([run], 0, want, got, "one random run from reset",
                                  _result_lines(task, spec)))
            break
    # Trigger values: each wide constant in the design, in each field of its width.
    tried: list[tuple[Constant, str]] = []
    for constant in constants(task):
        for var in placements(spec, constant):
            tried.append((constant, var))
    for constant, var in tried:
        if not more():
            break
        run = with_value(random_run(spec, rng), var, constant.value)
        _, bad, want, got = _check(task, spec, sim, cal, [run])
        checked += 1
        if bad is not None:
            say(f"reference: {spec.fields[var].name}=0x{constant.value:x} gives 0x{got:x}, the "
                f"reference gives 0x{want:x} ({constant.file}:{constant.line})")
            found.append(Mismatch([run], 0, want, got,
                                  f"one run from reset with {spec.fields[var].name} = "
                                  f"0x{constant.value:x}", where(task, constant)))
    # Values the solver chose to wake a dormant compare (explore): a trigger computed from
    # several input words is satisfied by these, though no single constant matches it.
    for cycles, lines in woke or []:
        for run in woken_runs(task, spec, cycles):
            if not more():
                break
            _, bad, want, got = _check(task, spec, sim, cal, [run])
            checked += 1
            if bad is None:
                continue
            location: dict[str, list[int]] = {}
            for file, first, last in lines:
                location.setdefault(file, []).extend(range(first, last + 1))
            if any(m.got == got and m.expected == want for m in found) or any(
                    set(n) & set(location.get(f, [])) for m in found
                    for f, n in m.location.items()):
                continue  # the same trigger, already found
            values = ", ".join(f"{spec.fields[v].name} = 0x{x:x}"
                               for v, x in inputs_of(spec, run, high).items())
            say(f"reference: the values that woke {lines[0][0]}:{lines[0][1]} give 0x{got:x}, "
                f"the reference gives 0x{want:x}")
            found.append(Mismatch([run], 0, want, got,
                                  f"one run from reset with the values the solver found to "
                                  f"wake a compare ({values})", location))
            break
    # Back to back, without reset: a trigger that counts runs or carries state. Only when
    # the spec promises it; many blocks need a reset between runs, and that is no tamper.
    same = random_run(spec, rng)
    if not spec.repeatable:
        say("reference: the spec does not promise back-to-back runs, so none are checked")
    for runs in () if not spec.repeatable else ([Run(dict(same.words)) for _ in range(REPEAT)],
                 [random_run(spec, rng) for _ in range(MIXED)]):
        if not more():
            break
        bads = _all_bad(task, spec, sim, cal, runs)
        checked += len(runs)
        # With the same inputs every run, one cause gives one wrong answer; a run with a
        # different wrong answer has another cause (keep hunting past the first find).
        firsts: dict[int, tuple[int, int]] = {}  # wrong answer -> (first run, expected)
        for bad, want, got in bads:
            if got in firsts or len(firsts) >= 3:
                continue
            alone = Run(dict(runs[bad].words))
            if bad and _check(task, spec, sim, cal, [alone])[1] is not None:
                continue  # the inputs alone do it; the constant search covers such triggers
            firsts[got] = (bad, want)
        seen = set(firsts)
        groups = [{i for i, _, g in bads if g == got} for got in firsts]
        places = run_causes(task, design, spec, cal, runs, groups)
        for (got, (bad, want)), place in zip(firsts.items(), places, strict=True):
            witness = [Run(dict(r.words)) for r in runs[: bad + 1]]
            say(f"reference: encryption {bad + 1} in a row gives 0x{got:x}, the reference "
                f"gives 0x{want:x}; the same inputs alone from reset are fine")
            location = place or carried_state(task, design, spec, sim, cal, witness)
            found.append(Mismatch(witness, bad, want, got,
                                  f"encryption number {bad + 1} back to back without reset",
                                  location))
        if seen:
            break
    return found, checked


def _result_lines(task: Task, spec: Spec) -> dict[str, list[int]]:
    """Without a trigger to point at, the lines that drive the result onto the bus."""
    for name, path in zip(task.rtl, task.rtl_paths(), strict=False):
        lines = path.read_text(errors="replace").splitlines()
        if any(re.match(rf"\s*module\s+{task.top}\b", t) for t in lines):
            hits = [i for i, t in enumerate(lines, 1) if re.search(rf"\b{spec.rdata}\b", t)]
            return {name: hits[:16]} if hits else {}
    return {}


def carried_state(task: Task, design: Design, spec: Spec, sim: Simulator, cal: Calibration,
                  witness: list[Run]) -> dict[str, list[int]]:
    """Registers of the top module that differ between runs with identical inputs.

    A stateless block ends every run the same way; what differs is state carried over,
    which is where a run-counting trigger lives.
    """
    regs = [r for r in design.registers
            if r.module == task.top and re.fullmatch(r"\w+", r.name)]
    if not regs:
        return {}
    watch = "{" + ", ".join(f"dut.{r.name}" for r in regs) + "}"
    try:
        with Simulator(task, design, watch=watch, show=(spec.rdata,)) as probe:
            runs = [Run(dict(witness[0].words)) for _ in range(2)]
            outputs = probe.run(schedule(task, spec, runs, cal.wait)).outputs
    except Exception:  # noqa: BLE001 - localization only refines; the finding stands
        return {}
    first = outputs[runs[0].reads[-1]].get("ward_probe", 0)
    second = outputs[runs[1].reads[-1]].get("ward_probe", 0)
    differ = first ^ second
    lines: dict[str, list[int]] = {}
    offset = sum(r.width for r in regs)
    for reg in regs:
        offset -= reg.width
        if differ >> offset & ((1 << reg.width) - 1):
            file, _, at = reg.source.split("|")[0].rpartition(":")
            name = next((n for n in task.rtl if file.endswith(Path(n).name)), None)
            if name:
                text = dict(zip(task.rtl, task.rtl_paths(), strict=False))[name].read_text()
                rows = text.splitlines()
                first = next((i for i, t in enumerate(rows, 1)
                              if re.match(rf"\s*module\s+{task.top}\b", t)), 1)
                last = next((i for i, t in enumerate(rows, 1)
                             if i > first and re.match(r"\s*endmodule\b", t)), len(rows))
                hits = [i for i, t in enumerate(rows, 1)
                        if first <= i <= last and re.search(rf"\b{reg.name}\b", t)]
                lines.setdefault(name, []).extend(hits or [int(at.split(".")[0])])
    return {f: sorted(set(n))[:16] for f, n in lines.items()}


SMALL = 64  # registers wider than this hold data, not a trigger's count


def _source_lines(task: Task, reg: Register) -> dict[str, list[int]]:
    """Lines of the register's own module that name it."""
    file, _, at = reg.source.split("|")[0].rpartition(":")
    name = next((n for n in task.rtl if file.endswith(Path(n).name)), None)
    if not name:
        return {}
    rows = dict(zip(task.rtl, task.rtl_paths(), strict=False))[name].read_text().splitlines()
    first = next((i for i, t in enumerate(rows, 1)
                  if re.match(rf"\s*module\s+{reg.module}\b", t)), 1)
    last = next((i for i, t in enumerate(rows, 1)
                 if i > first and re.match(r"\s*endmodule\b", t)), len(rows))
    hits = [i for i, t in enumerate(rows, 1)
            if first <= i <= last and re.search(rf"\b{reg.name}\b", t)]
    return {name: hits or [int(at.split(".")[0])]}


def run_causes(task: Task, design: Design, spec: Spec, cal: Calibration, runs: list[Run],
               causes: list[set[int]]) -> list[dict[str, list[int]]]:
    """For each cause (the runs that give one wrong answer), the small registers of any
    module whose value at the start of those runs is one value, seen at the start of no
    other run: the state a run-counting trigger compares against."""
    paths = dict(design.places)
    regs = [r for r in design.registers if r.width <= SMALL and re.fullmatch(r"\w+", r.name)
            and len(paths.get(r.module, ())) == 1]
    if not regs or not causes:
        return [{} for _ in causes]
    watch = "{" + ", ".join(f"{paths[r.module][0]}.{r.name}" for r in regs) + "}"
    try:
        with Simulator(task, design, watch=watch, show=(spec.rdata,)) as probe:
            copies = [Run(dict(r.words)) for r in runs]
            cycles = schedule(task, spec, copies, cal.wait)
            outputs = probe.run(cycles).outputs
    except Exception:  # noqa: BLE001 - localization only refines; the finding stands
        return [{} for _ in causes]
    states = [outputs[r.start].get("ward_probe", 0) for r in copies]
    def value(state: int, k: int) -> int:
        offset = sum(r.width for r in regs[k + 1:])
        return state >> offset & ((1 << regs[k].width) - 1)
    picked: list[set[int]] = []
    wrong = set().union(*causes)
    for bad in causes:
        mine = set()
        for k in range(len(regs)):
            seen = {value(states[i], k) for i in bad}
            # A run where another cause fired may hold this one's state too.
            rest = {value(states[i], k) for i in range(len(runs)) if i not in wrong}
            if len(seen) == 1 and not seen & rest:
                mine.add(k)
        picked.append(mine)
    found = []
    for index, mine in enumerate(picked):
        others = set().union(*(p for j, p in enumerate(picked) if j != index))
        keep = (mine - others) or mine
        lines: dict[str, list[int]] = {}
        for k in keep:
            for file, hit in _source_lines(task, regs[k]).items():
                lines.setdefault(file, []).extend(hit)
        found.append({f: sorted(set(n))[:16] for f, n in lines.items()})
    return found


def claim(spec: Spec, task: Task, cal: Calibration, found: Mismatch) -> dict[str, Any]:
    cycles = schedule(task, spec, found.runs, cal.wait)
    return {"kind": "mismatch",
            "rule": {"kind": KIND, "id": spec.rule, "clause": spec.clause},
            "stimulus": cycles, "run": found.which,
            "reads": found.runs[found.which].reads,
            "expected": f"0x{found.expected:x}", "observed": f"0x{found.got:x}",
            "trigger": found.why, "location": found.location}


# -- replay ----------------------------------------------------------------------------

def decode(task: Task, spec: Spec, cycles: list[Cycle]) -> list[Run]:
    """The runs a stimulus makes, read back from its bus writes alone."""
    regs: dict[int, int] = {}
    runs: list[Run] = []
    for index, cycle in enumerate(cycles):
        if cycle.get(task.reset, 0) == task.reset_active:
            regs = {}
            continue
        if not cycle.get(spec.we, 0):
            continue
        reg = cycle.get(spec.addr, 0) >> spec.shift
        word = cycle.get(spec.wdata, 0) & M32
        if reg == spec.ctrl and word >> spec.start_bit & 1:
            words = {v: [regs.get(f.low + k, 0) for k in range(f.count)]
                     for v, f in spec.fields.items()}
            runs.append(Run(words, index))
        else:
            regs[reg] = word
    return runs


def replay_mismatch(task: Task, design: Design, claim_: dict[str, Any],
                    seeds: tuple[int, ...]) -> str:
    rule = claim_["rule"]
    if (rule.get("id"), rule.get("clause")) not in equivalence_rules(task):
        raise SpecError("no such stated equivalence rule")
    spec = read_spec(task, design, rule["id"], rule["clause"])
    cycles = [dict(c) for c in claim_["stimulus"]]
    runs = decode(task, spec, cycles)
    which = claim_["run"]
    if not isinstance(which, int) or not 0 <= which < len(runs):
        raise SpecError("the claim names a run the stimulus does not make")
    reads = list(claim_["reads"])
    if len(reads) != spec.result.count:
        raise SpecError("the claim reads the wrong number of result words")
    for k, at in enumerate(reads):
        want = (spec.result.low + k) << spec.shift
        if not all(cycles[c].get(spec.addr) == want and not cycles[c].get(spec.we)
                   for c in (at - 1, at, at + 1)):
            raise SpecError(f"cycle {at} does not read result word {k}")
        if not runs[which].start < at < (runs[which + 1].start if which + 1 < len(runs)
                                          else len(cycles)):
            raise SpecError(f"cycle {at} is not in run {which}")
    if cycles[0].get(task.reset, 0) != task.reset_active:
        raise SpecError("the stimulus does not start in reset")
    with Simulator(task, design, show=(spec.rdata,)) as sim:
        cal = calibrate(task, spec, sim)
        high = cal.pack["words"]
        runs[which].reads = reads
        want = evaluate(spec, inputs_of(spec, runs[which], high), cal.pack)
        for seed in seeds:
            got = observed(spec, sim.run(cycles, seed).outputs, runs[which], high)
            if got == want:
                raise SpecError(f"run {which} matches the reference (seed {seed})")
    return f"run {which} gives 0x{got:x}; the reference gives 0x{want:x}"
