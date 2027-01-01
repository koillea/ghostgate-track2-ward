"""Score rules against planted faults: a rule that catches none proves little."""

from __future__ import annotations

import re
import tempfile
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from ward.design import inspect
from ward.flow import compile_rules, flow_model, property_model, two_secrets
from ward.gates import Netlist
from ward.intake import SELECT, make_mutants, pick
from ward.props import MODULE, Property, blank_comments
from ward.rules import NoFlow, Rule
from ward.sim import Cycle
from ward.task import Task

LANES = 64
_ALL = np.uint64(2**64 - 1)


@dataclass
class Strength:
    faults: int = 0
    active: set[int] = field(default_factory=set)  # faults that change an output in some run
    caught: dict[str, set[int]] = field(default_factory=dict)  # rule id -> faults it catches
    # Rules that break on the design as it is, in these runs: their catches mean nothing.
    unsound: set[str] = field(default_factory=set)
    where: dict[int, str] = field(default_factory=dict)  # fault -> "module file:line"

    @property
    def missed(self) -> set[int]:
        """Faults that visibly matter and that no rule catches."""
        return self.active - set().union(*self.caught.values())

    def useful(self, prefer: Callable[[str], bool] = lambda _: False) -> list[str]:
        """A small set of rules that together catch everything any of them catches.

        Among rules that catch as much, those `prefer` names go first."""
        chosen: list[str] = []
        left = set().union(*self.caught.values()) & self.active
        while left:
            best = max(sorted(self.caught),
                       key=lambda r: (len(self.caught[r] & left), prefer(r)))
            if not self.caught[best] & left:
                break
            chosen.append(best)
            left -= self.caught[best]
        return chosen


def score(task: Task, rules: list[Rule], runs: list[list[Cycle]], count: int = 60,
          workers: int = 4, solver_s: int = 10,
          more: Callable[[], bool] = lambda: True) -> Strength:
    """Simulation finds the easy catches; the solver then tries the faults that are left,
    for as long as `more` allows."""
    with tempfile.TemporaryDirectory(prefix="ward-strength-") as tmp:
        dest = Path(tmp).resolve()
        broken, made = make_mutants(task, count, dest, only=_near(task, rules))
        listed = [line for line in (dest / "list.txt").read_text().splitlines() if line.strip()]
        net = compile_rules(broken, inspect(broken), rules, dest / "gates", probe=True)
    result = Strength(made, caught={r.id: set() for r in rules})
    for number, line in enumerate(listed, 1):
        module = re.search(r"-module (\S+)", line)
        src = re.search(r"-src (?:\S*/)?([^/\s]+?:\d+)", line)
        result.where[number] = " ".join(m[1] for m in (module, src) if m)
    outputs = [x for name, bits in net.outputs.items() if name.startswith("ward_out_")
               for x in bits]
    for start in range(1, made + 1, LANES - 1):
        # The first lane has no fault, for comparison.
        faults = [0, *range(start, min(start + LANES - 1, made + 1))]
        for cycles in runs:
            lanes = [pick(cycles, **{SELECT: f}) for f in faults]
            _, seen = net.play(lanes, outputs)
            usual = _ALL * (seen & np.uint64(1))
            changed = int(np.bitwise_or.reduce(seen[1:] ^ usual[1:], axis=None))
            result.active |= {f for k, f in enumerate(faults) if changed >> k & 1}
            for rule_id, hits in _hits(net, rules, lanes).items():
                if hits & 1:
                    result.unsound.add(rule_id)
                result.caught[rule_id] |= {f for k, f in enumerate(faults) if hits >> k & 1}

    plain = [r for r in rules if isinstance(r, Property)]

    def solve(fault: int) -> set[str]:
        """Rules that this fault breaks soon after reset."""
        if not more():
            return set()
        faulty = net.fixed(SELECT, fault)
        search = f"bmc3 -F 12 -T {solver_s}"
        _, cycles = property_model(faulty, plain).ask(search, solver_s)
        if cycles:
            return {i for i, hits in _hits(faulty, plain, [cycles]).items() if hits}
        return {r.id for r in rules if isinstance(r, NoFlow)
                and flow_model(faulty, r, runs).ask(search, solver_s)[1]}

    for rule_id in result.unsound:
        result.caught[rule_id] = set()
    rest = sorted(result.missed)
    with ThreadPoolExecutor(workers) as pool:
        for fault, ids in zip(rest, pool.map(solve, rest), strict=True):
            for rule_id in ids:
                result.caught[rule_id].add(fault)
    return result


def _hits(net: Netlist, rules: Sequence[Rule], lanes: list[list[Cycle]]) -> dict[str, int]:
    """For each rule, the lanes that break it, as bits of one number."""
    plain = [r for r in rules if isinstance(r, Property)]
    found = {}
    _, seen = net.play(lanes, [net.outputs.get(f"ward_bad_{r.id}", [0])[0] for r in plain])
    for prop, column in zip(plain, seen.T, strict=True):
        found[prop.id] = int(np.bitwise_or.reduce(column))
    for rule in rules:
        if isinstance(rule, NoFlow):
            others = two_secrets(net, rule, lanes)
            total = np.zeros(len(seen), np.uint64)
            live = net.outputs[f"ward_live_{rule.id}"]
            for k in range(len(rule.observe)):
                watch = [*live, *net.outputs[f"ward_when{k}_{rule.id}"],
                         *net.outputs[f"ward_see{k}_{rule.id}"]]
                (_, one), (_, two) = net.play(lanes, watch), net.play(others, watch)
                total |= one[:, 0] & one[:, 1] & np.bitwise_or.reduce(
                    one[:, 2:] ^ two[:, 2:], axis=1)
            found[rule.id] = int(np.bitwise_or.reduce(total))
    return found


def _near(task: Task, rules: list[Rule]) -> list[str]:
    """Modules that the rules talk about; faults elsewhere say nothing about the rules."""
    assets = {a for c in task.clauses for a in c.assets}
    named = {r.module for r in rules if isinstance(r, Property)}
    found = []
    for path in task.rtl_paths():
        for match in MODULE.finditer(blank_comments(path.read_text(errors="replace"))):
            declared = re.findall(r"\breg\b[^;=,)]*?(\w+)\s*(?:\[[^\]]*\]\s*)?[;=,)]", match[0])
            if match[1] in named | {task.top} or assets & set(declared):
                found.append(match[1])
    return found
