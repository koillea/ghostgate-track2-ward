"""Security rules: the checkable form of a threat-model clause.

A rule is either a plain property, or "this secret must not influence those outputs".
The second kind is checked on two copies of the design that receive the same inputs
except for the secret. If an observed output ever differs between the copies, the
secret influenced it. No trusted original is needed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ward.design import Design
from ward.props import Property, PropertyError, check_expression, check_name
from ward.task import Task

PAIR = "ward_pair"


@dataclass(frozen=True)
class NoFlow:
    id: str
    clause: str
    secret: tuple[str, ...]  # inputs that carry the secret
    secret_when: str  # when they carry it
    observe: tuple[tuple[str, str], ...]  # (output, condition under which it is public)
    assume: str = "1"  # runs that break this are ignored from then on

    def __post_init__(self) -> None:
        for name in (self.id, *self.secret, *(n for n, _ in self.observe)):
            check_name(name)
        for expr in (self.secret_when, self.assume, *(c for _, c in self.observe)):
            check_expression(self.id, expr)
        if not self.secret or not self.observe:
            raise PropertyError(f"{self.id}: needs a secret and something to observe")

    def to_json(self) -> dict[str, Any]:
        return {"kind": "no_flow", "id": self.id, "clause": self.clause,
                "secret": list(self.secret), "secret_when": self.secret_when,
                "observe": dict(self.observe), "assume": self.assume}


Rule = Property | NoFlow


def rule_from_json(raw: dict[str, Any], clause: str | None = None) -> Rule:
    raw = {"clause": clause, **raw} if clause else raw
    kind = raw.get("kind")
    if kind == "property":
        return Property.from_json(raw)
    if kind != "no_flow":
        raise PropertyError(f"unknown kind of rule: {kind}")
    try:
        return NoFlow(str(raw["id"]), str(raw["clause"]), tuple(map(str, raw["secret"])),
                      str(raw["secret_when"]),
                      tuple((str(k), str(v)) for k, v in raw["observe"].items()),
                      str(raw.get("assume", "1")))
    except (KeyError, TypeError, AttributeError) as exc:
        raise PropertyError(f"malformed rule: {exc!r}") from exc


def rules_of(task: Task) -> list[Rule]:
    return readable_rules(task)[0]


PROSE = re.compile(r"[A-Za-z]{2,}\s+[A-Za-z]{2,}\s+[A-Za-z]{2,}")
FROM_PROSE = "ward_from_prose"


def as_written(raw: dict[str, Any]) -> dict[str, Any]:
    """A no-flow rule whose observe condition is a sentence, not an expression.

    "The key word appears on a later read" says when the output counts as a leak, not an
    expression the Ward can evaluate. Such a rule is checked on every read, with result
    registers set aside as for any no-flow rule, and a break counts only if the secret
    word itself appears on the output: the plain meaning of the sentence.
    """
    observe = raw.get("observe")
    if raw.get("kind") != "no_flow" or not isinstance(observe, dict):
        return raw
    if not any(isinstance(c, str) and PROSE.search(c) for c in observe.values()):
        return raw
    return {**raw, "observe": {name: "1" for name in observe}, FROM_PROSE: True}


def readable_rules(task: Task) -> tuple[list[Rule], list[tuple[str, str]]]:
    """The rules the Ward can check, and (rule id, reason) for each it cannot read.

    A threat model may hold rules of a kind the Ward does not know, or conditions written
    in prose. Those are reported as not checked; they must never stop the run.
    """
    rules: list[Rule] = []
    unread: list[tuple[str, str]] = []
    for clause in task.clauses:
        for raw in clause.rules:
            raw = as_written(raw)
            try:
                rules.append(rule_from_json(raw, clause.id))
            except PropertyError as exc:
                unread.append((str(raw.get("id", f"{clause.id}?")), str(exc)[:200]))
    return rules, unread


def _wire(kind: str, width: int, name: str) -> str:
    return f"{kind} wire [{width - 1}:0] {name}"


def bind(task: Task, design: Design, rule: Rule, dest: Path) -> tuple[Task, Design, Property]:
    """The design and plain property on which `rule` can be checked."""
    if isinstance(rule, Property):
        return task, design, rule
    for name in rule.secret:
        if name not in design.inputs:
            raise PropertyError(f"{rule.id}: {name} is not an input")
    for name, _ in rule.observe:
        if name not in design.outputs:
            raise PropertyError(f"{rule.id}: {name} is not an output")
    inputs = {**design.inputs, **{f"{n}_ward_b": design.inputs[n] for n in rule.secret}}
    second = {n: f"({rule.secret_when}) ? {n}_ward_b : {n}" for n in rule.secret}
    ports_a = [f".{n}({n})" for n in (*design.inputs, *design.outputs)]
    ports_b = [f".{n}({second.get(n, n)})" for n in design.inputs]
    ports_b += [f".{n}({n}_ward_b)" for n in design.outputs]
    declared = [_wire("input", w, n) for n, w in inputs.items()]
    declared += [_wire("output", w, n) for n, w in design.outputs.items()]
    declared += [_wire("output", w, f"{n}_ward_b") for n, w in design.outputs.items()]
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "ward_pair.sv").write_text(
        f"module {PAIR} (\n  " + ",\n  ".join(declared) + "\n);\n"
        f"  {task.top} a ({', '.join(ports_a)});\n"
        f"  {task.top} b ({', '.join(ports_b)});\n"
        "  reg ward_kept = 1'b1;\n"
        f"  wire ward_ok = ward_kept && ({rule.assume});\n"
        f"  always @(posedge {task.clock}) ward_kept <= ward_ok;\n"
        "endmodule\n"
    )
    same = " && ".join(f"(!({cond}) || {n} == {n}_ward_b)" for n, cond in rule.observe)
    pair = task.with_rtl(PAIR, (*task.rtl_paths(), dest / "ward_pair.sv"))
    outputs = {**design.outputs, **{f"{n}_ward_b": w for n, w in design.outputs.items()}}
    paired = Design(inputs, outputs, design.registers, design.signals, design.cells)
    # Outputs are compared from the second cycle on, once reset has reached the registers.
    when = f"ward_ok && !({task.in_reset()})"
    return pair, paired, Property(rule.id, rule.clause, PAIR, when, same)
