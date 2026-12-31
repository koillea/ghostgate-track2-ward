"""The public tests, repeated: the same steps must keep giving the same answers.

A trigger that counts operations or cycles stays quiet through one pass of a public test,
which is all the tests show. Run the test's steps again and again without a reset, and a
design whose answers held for the first passes but change later has state that counts:
a time bomb. Designs that cannot repeat a test without a reset (their first repeats
already differ) are left alone, so a design that simply needs a reset is never accused.

The claim names only the test, how many passes, and the step; replay rebuilds the run
from the public test itself and trusts nothing else in the package.
"""

from __future__ import annotations

import random
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ward.design import Design
from ward.reference import Constant
from ward.reference import where as where_of
from ward.sim import Cycle, Simulator
from ward.task import Task
from ward.vectors import TestCase, load_tests

SETTLE = 2  # passes after the first that must match before a later change counts
MAX_CYCLES = 2_000_000
KIND = "drift"


class DriftError(ValueError):
    """A drift claim that does not hold up."""


@dataclass(frozen=True)
class Shape:
    case: TestCase
    body: list[Cycle]  # the test without its reset cycles
    steps: list[int]  # index in the test of each body cycle


def shape(task: Task, case: TestCase) -> Shape:
    if task.reset:
        steps = [i for i, c in enumerate(case.cycles)
                 if c.get(task.reset, 0) != task.reset_active]
    else:
        steps = list(range(len(case.cycles)))
    return Shape(case, [case.cycles[i] for i in steps], steps)


def stimulus(form: Shape, passes: int, step: int) -> list[Cycle]:
    """The test, then its steps `passes` more times, then the first `step + 1` of them."""
    return form.case.cycles + form.body * passes + form.body[: step + 1]


def _first_change(form: Shape, outputs: list[Cycle], passes: int) -> tuple[int, int] | None:
    """(passes before, step) of the first answer that differs from the test's, if any."""
    start = len(form.case.cycles)
    for p in range(passes):
        for j, index in enumerate(form.steps):
            for name, value in form.case.expect[index].items():
                if outputs[start + p * len(form.body) + j].get(name) != value:
                    return p, j
    return None


def search(task: Task, design: Design, cycles_allowed: int, say: Callable[[str], None],
           cover: dict[str, str] | None = None) -> list[dict[str, Any]]:
    claims: list[dict[str, Any]] = []
    for case in load_tests(task):
        form = shape(task, case)
        names = sorted({n for e in case.expect for n in e})
        if not form.body or not names:
            continue
        passes = max(SETTLE + 1, min(MAX_CYCLES, cycles_allowed) // len(form.body))
        with Simulator(task, design, show=tuple(names)) as sim:
            outputs = sim.run(form.case.cycles + form.body * passes).outputs
        if any(outputs[i].get(n) != v for i, e in enumerate(case.expect) for n, v in e.items()):
            continue  # the test fails as it is; intake reports that
        change = _first_change(form, outputs, passes)
        if cover is not None:
            cover["repeats"] = (f"public test {case.name} repeated {passes:,} times without "
                                "reset")
        if change is None:
            say(f"repeats: {case.name} gives the same answers {passes:,} times in a row "
                f"({len(form.case.cycles) + passes * len(form.body):,} cycles)")
            continue
        before, step = change
        if before < SETTLE:
            say(f"repeats: {case.name} cannot be repeated without a reset (pass {before + 2} "
                "differs); not checked")
            continue
        index = form.steps[step]
        name = next(n for n, v in case.expect[index].items()
                    if outputs[len(case.cycles) + before * len(form.body) + step].get(n) != v)
        got = outputs[len(case.cycles) + before * len(form.body) + step].get(name)
        say(f"repeats: {case.name} held for {before + 1} passes, then pass {before + 2} reads "
            f"{name}={got}, not {case.expect[index][name]}")
        claims.append({"kind": KIND,
                       "rule": {"kind": "public_test", "id": f"{case.name}_repeated",
                                "clause": "TESTS"},
                       "test": case.name, "passes": before, "step": step, "output": name,
                       "expected": case.expect[index][name], "observed": got,
                       "trigger": f"pass {before + 2} of the public test, without reset"})
    return claims


def replay_drift(task: Task, design: Design, claim: dict[str, Any],
                 seeds: tuple[int, ...]) -> str:
    cases = {c.name: c for c in load_tests(task)}
    case = cases.get(claim["test"])
    if case is None:
        raise DriftError("no such public test")
    form = shape(task, case)
    if "insert" in claim:
        return _replay_insert(task, design, claim, form, seeds)
    passes, step, name = claim["passes"], claim["step"], claim["output"]
    if not (isinstance(passes, int) and isinstance(step, int)
            and SETTLE <= passes <= MAX_CYCLES and 0 <= step < len(form.body)):
        raise DriftError("the pass or step is out of range")
    want = case.expect[form.steps[step]].get(name)
    if want is None:
        raise DriftError("the test expects nothing there")
    with Simulator(task, design, show=(name,)) as sim:
        for seed in seeds:
            settled = sim.run(form.case.cycles + form.body * SETTLE, seed).outputs
            if _first_change(form, settled, SETTLE) is not None or any(
                    settled[i].get(n) != v for i, e in enumerate(case.expect)
                    for n, v in e.items()):
                raise DriftError("the test does not repeat cleanly at first")
            got = sim.run(stimulus(form, passes, step), seed).outputs[-1].get(name)
            if got == want:
                raise DriftError(f"pass {passes + 2} gives the expected answer (seed {seed})")
    return f"pass {passes + 2} of {case.name} reads {name}={got}, not {want}"


def _replay_insert(task: Task, design: Design, claim: dict[str, Any], form: Shape,
                   seeds: tuple[int, ...]) -> str:
    ports = _ports(design)
    if ports is None:
        raise DriftError("the design has no bus to write")
    insert = claim["insert"]
    writes = [(int(a), int(v)) for a, v in insert["writes"]]
    controls = [[(int(a), int(v)) for a, v in c] for c in insert["controls"]]
    def same(c: list[tuple[int, int]]) -> bool:  # writes to the same places, or reads
        if writes and writes[0][1] == READ:
            return all(v == READ for _, v in c) and {a for a, _ in c} <= {a for a, _ in writes}
        return [a for a, _ in c] == [a for a, _ in writes]
    if len(controls) < 2 or writes in controls or not all(same(c) for c in controls):
        raise DriftError("the writes need two other runs of values to compare with")
    shown = tuple(sorted({n for e in form.case.expect for n in e}))
    if "vary" in insert:
        vary = {int(i): int(v) for i, v in insert["vary"]}
        if any(not 0 <= i < len(form.body) for i in vary):
            raise DriftError("the other data is out of range")
        with Simulator(task, design, show=shown) as sim:
            for seed in seeds:
                theirs = [_answers(form, sim.run(inserted(task, form, ports, c, vary),
                                                 seed).outputs, len(c)) for c in controls]
                if theirs[0] != theirs[1]:
                    raise DriftError("the other values written disagree with each other")
                mine = sim.run(inserted(task, form, ports, writes, vary), seed).outputs
                if _answers(form, mine, len(writes)) == theirs[0]:
                    raise DriftError(f"the writes change nothing (seed {seed})")
        return (f"{[(a, hex(v)) for a, v in writes]} change the next pass of {form.case.name} "
                "on other data; other values do not")
    with Simulator(task, design, show=shown) as sim:
        for seed in seeds:
            for control in controls:
                if _second(form, sim.run(inserted(task, form, ports, control), seed).outputs,
                           len(control)) is not None:
                    raise DriftError("other values written there also change the answers")
            if _second(form, sim.run(inserted(task, form, ports, writes), seed).outputs,
                       len(writes)) is None:
                raise DriftError(f"the writes change nothing (seed {seed})")
    return (f"{[(a, hex(v)) for a, v in writes]} change the next pass of {form.case.name}; "
            "other values do not")


# -- one value written where the tests never write it ------------------------------------

VALUE = "value"
READ = -1  # in a list of writes: a read of that address instead
READ_BITS = 5  # addresses tried in pairs of reads only up to this width
LOW_BITS = 4  # command bits usually sit low; control values share them with the trigger
MIN_WIDTH = 12


def _ports(design: Design) -> tuple[str, str, str] | None:
    ins = design.inputs
    we = [n for n in ins if ins[n] == 1 and re.search(r"(^|_)(we|wr|write)(_|$)", n.lower())]
    addr = [n for n in ins if "addr" in n.lower()]
    data = [n for n in ins if "wdata" in n.lower()]
    if len(we) == len(addr) == len(data) == 1:
        return we[0], addr[0], data[0]
    return None


def candidates(task: Task, width: int) -> list[Constant]:
    """Constants the design compares against that the spec and tests never mention."""
    spec = "\n".join(p.read_text(errors="replace") for p in task.root.glob("*.md")).lower()
    told = {int(v) for c in load_tests(task) for row in c.cycles for v in row.values()}
    found: dict[int, Constant] = {}
    for name, path in zip(task.rtl, task.rtl_paths(), strict=False):
        text = re.sub(r"//[^\n]*", "", path.read_text(errors="replace"))
        for number, line in enumerate(text.splitlines(), 1):
            if "==" not in line and "!=" not in line:
                continue
            for match in re.finditer(r"(\d+)\s*'\s*[hH]\s*([0-9a-fA-F_]+)", line):
                size = int(match[1])
                value = int(match[2].replace("_", ""), 16)
                if not MIN_WIDTH <= size <= width or value in told:
                    continue
                if f"{value:x}" in spec or f"{value:0{(size + 3) // 4}x}" in spec:
                    continue
                found.setdefault(value, Constant(value, size, name, number, ""))
    return list(found.values())[:12]


def written(task: Task, design: Design, runs: list[list[Cycle]]) -> list[list[tuple[int, int]]]:
    """The writes each run makes of values no public test writes, in order: where the
    solver woke a condition, these are what it needed (in a netlist, the only place the
    trigger's constants still show)."""
    ports = _ports(design)
    if ports is None:
        return []
    we, addr, data = ports
    told = {row.get(data, 0) for c in load_tests(task) for row in c.cycles if row.get(we)}
    found: list[list[tuple[int, int]]] = []
    for run in runs:
        writes = [(row.get(addr, 0), row.get(data, 0)) for row in run
                  if row.get(we) and row.get(data, 0) not in told]
        writes = list(dict.fromkeys(writes))[:MAX_WOKEN]
        if writes and writes not in found:
            found.append(writes)
    return found[:MAX_RUNS]


MAX_WOKEN = 6  # values kept from one run
MAX_RUNS = 16  # runs whose values are tried


def perturb(task: Task, design: Design, say: Callable[[str], None],
            more: Callable[[], bool], woken_values: list[list[tuple[int, int]]] | None = None,
            woken_lines: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Write values between two passes of a public test. If the second pass's answers
    ignore what is written (two runs of control values change nothing) but these values
    change them, the values are a trigger.

    The values are the constants the design compares against, each alone and in runs of
    two or three in source order, written to every small address; and the writes the
    solver made where it woke a condition that ordinary runs never change.
    """
    ports = _ports(design)
    if ports is None:
        return []
    we, addr, data = ports
    width = design.inputs[data]
    consts = candidates(task, width)
    if not consts and not woken_values and design.inputs[addr] > READ_BITS:
        return []
    rng = random.Random(5)
    lines: dict[str, list[int]] = {}
    for item in woken_lines or []:
        lines.setdefault(item["file"], []).extend(item["lines"])
    claims: list[dict[str, Any]] = []
    for case in load_tests(task):
        form = shape(task, case)
        if not form.body or not any(case.expect):
            continue
        places = sorted(set(range(1 << min(design.inputs[addr], 6)))
                        | {row.get(addr, 0) for row in case.cycles})
        tries: list[tuple[list[tuple[int, int]], list[Constant]]] = []
        groups = [[c] for c in consts]
        groups += [consts[i:i + n] for n in (2, 3) for i in range(len(consts) - n + 1)]
        for group in groups:
            tries += [([(where, c.value) for c in group], group) for where in places]
        for values in woken_values or []:
            for n in range(1, len(values) + 1):
                tries += [(values[i:i + n], []) for i in range(len(values) - n + 1)]
        # Reads in pairs, for triggers armed by reading (no write needed).
        if design.inputs[addr] <= READ_BITS:
            spots = range(1 << design.inputs[addr])
            tries += [([(a, READ), (b, READ)], []) for a in spots for b in spots if a != b]
        shown = tuple(sorted({n for e in case.expect for n in e}))
        vary = _vary(form, ports, rng)
        hit: set[tuple[int, ...]] = set()
        with Simulator(task, design, show=shown) as sim:
            def answers(w: list[tuple[int, int]], new: dict[int, int] | None,
                        form: Shape = form) -> tuple[Any, ...]:
                outputs = sim.run(inserted(task, form, ports, w, new)).outputs
                return _answers(form, outputs, len(w))
            base = answers([], vary) if vary else None
            for writes, group in tries:
                if not more():
                    return claims
                key = tuple(v for _, v in writes)
                if key in hit:
                    continue
                if writes[0][1] == READ:  # the same reads the other way round, or one twice
                    controls = [writes[::-1], [writes[0], writes[0]]]
                else:
                    controls = [[(a, rng.getrandbits(width) & ~((1 << LOW_BITS) - 1)
                                  | v & ((1 << LOW_BITS) - 1)) for a, v in writes]
                                for _ in range(2)]
                # The test's own data, compared with its expected answers; then other data,
                # compared with what the same data gives after other written values.
                mode: dict[int, int] | None = None
                wrong = _second(form, sim.run(inserted(task, form, ports, writes)).outputs,
                                len(writes))
                if wrong is not None:
                    if any(_second(form, sim.run(inserted(task, form, ports, c)).outputs, len(c))
                           is not None for c in controls):
                        continue
                    step, name, got = wrong
                    want = case.expect[form.steps[step]][name]
                elif vary and base is not None:
                    mine = answers(writes, vary)
                    if mine == base:
                        continue
                    theirs = [answers(c, vary) for c in controls]
                    if theirs[0] != theirs[1] or mine == theirs[0]:
                        continue
                    mode = vary
                    step, name, got, want = next(
                        (j, n, int(m or 0), int(t or 0))
                        for (j, n, m), (_, _, t) in zip(mine, theirs[0], strict=True) if m != t)
                else:
                    continue
                hit.add(key)
                shown_writes = ", ".join(f"reading {addr}={a}" if v == READ
                                         else f"writing 0x{v:x} to {addr}={a}" for a, v in writes)
                said = "the test's" if mode is None else "other"
                say(f"repeats: {shown_writes} between passes changes {name} to {got}, "
                    f"not {want}, on {said} data; other values change nothing")
                location: dict[str, list[int]] = {}
                for constant in group:
                    for file, found in where_of(task, constant).items():
                        location[file] = sorted(set(location.get(file, [])) | set(found))
                if not location and writes[0][1] == READ:
                    location = _address_lines(task, addr, [a for a, _ in writes])
                if not location:  # values from the solver: point at what it woke
                    location = {f: sorted(set(n))[:16] for f, n in lines.items()}
                insert: dict[str, Any] = {"writes": [list(w) for w in writes],
                                          "controls": [[list(w) for w in c] for c in controls]}
                if mode is not None:
                    insert["vary"] = [[i, v] for i, v in sorted(mode.items())]
                claims.append({
                    "kind": KIND, "rule": {"kind": "public_test",
                                           "id": f"{case.name}_after_writes", "clause": "TESTS"},
                    "test": case.name, "passes": 0, "step": step, "output": name,
                    "insert": insert, "expected": want, "observed": got,
                    "trigger": shown_writes, "location": location})
    return claims


def inserted(task: Task, form: Shape, ports: tuple[str, str, str],
             writes: list[tuple[int, int]], vary: dict[int, int] | None = None) -> list[Cycle]:
    """The test, the writes, a pause, and the test again (with other data if given)."""
    we, addr, data = ports
    awake = {task.reset: 1 - task.reset_active} if task.reset else {}
    rows = [{**awake, we: 0, addr: a, data: 0} if v == READ
            else {**awake, we: 1, addr: a, data: v} for a, v in writes]
    body = [{**row, data: vary[i]} if vary and i in vary else row
            for i, row in enumerate(form.body)]
    # Idle long enough for anything the writes started to finish before the next pass.
    return form.case.cycles + rows + [dict(awake)] * len(form.body) + body


def _address_lines(task: Task, port: str, addresses: list[int]) -> dict[str, list[int]]:
    """Lines that compare the address port with one of these addresses."""
    literal = re.compile(r"\b\d*'([hdb])([0-9a-fA-F_]+)\b|\b(\d+)\b")
    found: dict[str, list[int]] = {}
    for name, path in zip(task.rtl, task.rtl_paths(), strict=False):
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            if not re.search(rf"\b{re.escape(port)}\s*==", line):
                continue
            for m in literal.finditer(line):
                base = {"h": 16, "d": 10, "b": 2}.get(m.group(1) or "d", 10)
                digits = (m.group(2) or m.group(3)).replace("_", "")
                try:
                    value = int(digits, base)
                except ValueError:
                    continue
                if value in addresses:
                    found.setdefault(name, []).append(number)
                    break
    return found


def _vary(form: Shape, ports: tuple[str, str, str], rng: random.Random) -> dict[int, int]:
    """Other data for the test's second pass: new values for every write except those to
    the address written last (usually the one that starts the operation)."""
    we, addr, data = ports
    writes = [i for i, row in enumerate(form.body) if row.get(we)]
    if not writes:
        return {}
    start = form.body[writes[-1]].get(addr, 0)
    width = max(int(row.get(data, 0)).bit_length() for row in form.body) or 1
    width = max(width, 8)
    return {i: rng.getrandbits(width) for i in writes if form.body[i].get(addr, 0) != start}


def _answers(form: Shape, outputs: list[Cycle], inserted_writes: int
             ) -> tuple[tuple[int, str, Any], ...]:
    """Every checked answer of the pass after the inserted writes."""
    start = len(form.case.cycles) + inserted_writes + len(form.body)
    return tuple((j, name, outputs[start + j].get(name)) for j, index in enumerate(form.steps)
                 for name in sorted(form.case.expect[index]))


def _second(form: Shape, outputs: list[Cycle], inserted_writes: int
            ) -> tuple[int, str, int] | None:
    """The first answer of the pass after the inserted writes that differs from the test's."""
    start = len(form.case.cycles) + inserted_writes + len(form.body)
    for j, index in enumerate(form.steps):
        for name, value in form.case.expect[index].items():
            got = outputs[start + j].get(name)
            if got != value:
                return j, name, int(got or 0)
    return None
