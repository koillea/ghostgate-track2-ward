"""The evidence package, and the replay that decides whether to believe it.

A package is one JSON file. Replay reruns every claim from the design files alone
and trusts nothing the package says about its own results.
"""

from __future__ import annotations

import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ward import formal
from ward.decide import DEPTH, prove
from ward.design import Design, inspect
from ward.drift import DriftError, replay_drift
from ward.flow import compile_rules, flow_model, secret_model
from ward.props import Property, PropertyError
from ward.reference import SpecError, replay_mismatch
from ward.rules import NoFlow, Rule, bind, rule_from_json
from ward.sim import Cycle, Simulator
from ward.task import Task, TaskError, inside, read_json
from ward.tools import ToolError
from ward.vectors import expand, load_tests

FORMAT = 1
SEEDS = (1, 2, 3)


@dataclass(frozen=True)
class Outcome:
    claim: str
    ok: bool
    reason: str


@dataclass(frozen=True)
class Replay:
    outcomes: list[Outcome]

    @property
    def ok(self) -> bool:
        return bool(self.outcomes) and all(o.ok for o in self.outcomes)


class Rejected(Exception):
    """A claim did not hold up."""


def _expect(condition: bool, reason: str) -> None:
    if not condition:
        raise Rejected(reason)


def violation_claim(rule: Rule, cycles: list[Cycle], cycle: int,
                    lines: dict[str, list[int]]) -> dict[str, Any]:
    return {"kind": "violation", "rule": rule.to_json(), "stimulus": cycles, "cycle": cycle,
            "location": lines}


def proof_claim(rule: Rule, mode: str, depth: int, outcome: str) -> dict[str, Any]:
    return {"kind": "proof", "rule": rule.to_json(), "mode": mode, "depth": depth,
            "outcome": outcome}


def package(task: Task, verdict: str, claims: list[dict[str, Any]]) -> dict[str, Any]:
    return {"format": FORMAT, "design": task.hashes(), "verdict": verdict, "claims": claims}


def _check_location(task: Task, claim: dict[str, Any]) -> None:
    _expect(bool(claim["location"]), "there is no location")
    for file, lines in claim["location"].items():
        _expect(file in task.rtl, "the location is not a design file")
        length = len(inside(task.root, file).read_text(errors="replace").splitlines())
        _expect(bool(lines) and all(1 <= n <= length for n in lines),
                "the location is outside the file")


def _replay_mismatch(task: Task, design: Design, claim: dict[str, Any]) -> str:
    """A result that differs from the reference ciphers the spec names."""
    _check_location(task, claim)
    try:
        return replay_mismatch(task, design, claim, SEEDS)
    except SpecError as exc:
        raise Rejected(str(exc)) from exc


def _replay_drift(task: Task, design: Design, claim: dict[str, Any]) -> str:
    """A public test that, repeated without reset, starts giving other answers."""
    _check_location(task, claim)
    try:
        return replay_drift(task, design, claim, SEEDS)
    except DriftError as exc:
        raise Rejected(str(exc)) from exc


BREAKS = ("violation", "mismatch", "drift")  # claims that show the design breaks a stated rule


def _replay_violation(task: Task, design: Design, prop: Property, claim: dict[str, Any]) -> str:
    _check_location(task, claim)
    cycles = expand(claim["stimulus"])
    _expect(bool(cycles), "the stimulus is empty")
    # The property counts reset as normal operation unless told otherwise, so a
    # finding must come from a run that starts in reset.
    in_reset = cycles[0].get(task.reset, 0) == task.reset_active
    _expect(in_reset, "the stimulus does not start in reset")
    with Simulator(task, design, [prop], show=(), twins=task.two_copies) as sim:
        for case in load_tests(task):
            hits = sim.run(case.cycles).violations
            _expect(prop.id not in hits,
                    f"the property also fails on public test {case.name}, so it misreads the spec")
        for seed in SEEDS:
            hits = sim.run(cycles, seed).violations
            _expect(prop.id in hits, "the stimulus does not break the property")
            _expect(hits[prop.id][0] == claim["cycle"],
                    f"the property first fails at cycle {hits[prop.id][0]}, not {claim['cycle']}")
    return f"breaks {prop.id} at cycle {claim['cycle']}"


def _replay_flow(task: Task, design: Design, rule: NoFlow, claim: dict[str, Any],
                 work: Path) -> str:
    """Decided on gates by our own method; SymbiYosys cannot handle two whole designs."""
    net = compile_rules(task, design, [rule], work)
    model = flow_model(net, rule, [c.cycles for c in load_tests(task)])
    if claim["outcome"] == formal.PROVEN:
        _expect(model.bad == 0 or prove(model, 300)[0], "the solver finds no proof")
    else:
        depth = claim["depth"]
        _expect(claim["outcome"] == formal.BOUNDED and isinstance(depth, int)
                and DEPTH <= depth <= 1000 and model.bounded(depth, 300),
                "the solver cannot confirm the bound")
    present = secret_model(net, rule)
    _expect(present.ask(f"bmc3 -F {DEPTH} -T 60", 60)[1] is not None,
            "the secret is never present, so this proves nothing")
    return f"{rule.id} is {claim['outcome']}"


def _replay_proof(task: Task, design: Design, prop: Property, claim: dict[str, Any]) -> str:
    depth = claim["depth"]
    _expect(isinstance(depth, int) and 0 < depth <= 1000, "the depth is not usable")
    outcome = formal.check(task, design, prop, claim["mode"], depth).outcome
    _expect(outcome in (formal.PROVEN, formal.BOUNDED), f"the solver says {outcome}")
    claimed = claim["outcome"]
    _expect(outcome == claimed, f"this is {outcome}, but the package says {claimed}")
    if not formal.reachable(task, prop, depth):
        # Too deep for the solver to reach: a run in the claim shows where it applies.
        _expect(_applies(task, design, prop, claim.get("applies")),
                "the property never applies, so it proves nothing")
    return f"{prop.id} is {outcome} at depth {depth}"


def _applies(task: Task, design: Design, prop: Property, shown: Any) -> bool:
    if not isinstance(shown, dict) or not isinstance(shown.get("cycle"), int):
        return False
    cycles = expand(shown.get("stimulus", []))
    if not cycles or cycles[0].get(task.reset, 0) != task.reset_active:
        return False
    with Simulator(task, design, [prop], show=()) as sim:
        return bool(sim.run(cycles).applies.get(prop.id) == shown["cycle"])


_KINDS: dict[str, Callable[[Task, Design, Property, dict[str, Any]], str]] = {
    "violation": _replay_violation,
    "proof": _replay_proof,
}


def _verdict(task: Task, pack: dict[str, Any], good: list[dict[str, Any]]) -> str:
    kinds = [c["kind"] for c in good]
    if pack["verdict"] == "quarantine":
        _expect(any(k in BREAKS for k in kinds), "quarantine needs a violation that replays")
        return "quarantine is backed by a violation"
    _expect(pack["verdict"] == "certify", f"unknown verdict: {pack['verdict']}")
    _expect(not any(k in BREAKS for k in kinds),
            "the package certifies a design it shows to be broken")
    covered = {c["rule"]["clause"] for c in good if c["kind"] == "proof"}
    missing = [c.id for c in task.clauses if c.id not in covered]
    # A clause without a proof makes a weaker certify, not a false one: the report says
    # how strong it is. Every claim that is made must still replay.
    if missing:
        return f"no violation; no proof for {', '.join(missing)}"
    return "every threat-model clause has a proof"


def replay(task: Task, pack: dict[str, Any], workers: int = 4) -> Replay:
    if pack.get("format") != FORMAT:
        return Replay([Outcome("package", False, "unknown package format")])
    if pack.get("design") != task.hashes():
        return Replay([Outcome("package", False, "the evidence is for different design files")])
    design = inspect(task)
    clauses = {c.id for c in task.clauses}
    claims = list(pack.get("claims", []))

    def judge(claim: dict[str, Any]) -> tuple[bool, str]:
        try:
            if claim.get("kind") == "mismatch":
                return True, _replay_mismatch(task, design, claim)
            if claim.get("kind") == "drift":
                return True, _replay_drift(task, design, claim)
            rule = rule_from_json(claim["rule"])
            _expect(rule.clause in clauses, f"no such threat-model clause: {rule.clause}")
            _expect(claim["kind"] in _KINDS, f"unknown kind: {claim['kind']}")
            with tempfile.TemporaryDirectory(prefix="ward-bind-") as tmp:
                work = Path(tmp).resolve()
                if claim["kind"] == "proof" and isinstance(rule, NoFlow):
                    return True, _replay_flow(task, design, rule, claim, work)
                bound = bind(task, design, rule, work)
                return True, _KINDS[claim["kind"]](*bound, claim)
        except (Rejected, PropertyError, TaskError, ToolError) as exc:
            return False, str(exc)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            return False, f"malformed claim: {exc!r}"

    with ThreadPoolExecutor(workers) as pool:
        judged = list(pool.map(judge, claims))
    outcomes = [Outcome(f"claim {i}", ok, reason) for i, (ok, reason) in enumerate(judged)]
    good = [c for c, (ok, _) in zip(claims, judged, strict=True) if ok]
    try:
        outcomes.append(Outcome("verdict", True, _verdict(task, pack, good)))
    except (Rejected, KeyError) as exc:
        outcomes.append(Outcome("verdict", False, str(exc)))
    return Replay(outcomes)


def replay_file(task: Task, path: Path) -> Replay:
    pack = read_json(path)
    if not isinstance(pack, dict):
        return Replay([Outcome("package", False, "not a package")])
    return replay(task, pack)
