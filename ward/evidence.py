"""The evidence package, and the replay that decides whether to believe it.

A package is one JSON file. Replay reruns every claim from the design files alone
and trusts nothing the package says about its own results.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ward import formal
from ward.design import Design, inspect
from ward.props import Property, PropertyError
from ward.sim import Cycle, Simulator
from ward.task import Task, TaskError, inside, read_json
from ward.tools import ToolError
from ward.vectors import load_tests, values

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


def violation_claim(prop: Property, cycles: list[Cycle], cycle: int, file: str,
                    lines: tuple[int, int]) -> dict[str, Any]:
    return {"kind": "violation", "property": prop.to_json(), "stimulus": cycles, "cycle": cycle,
            "location": {"file": file, "from": lines[0], "to": lines[1]}}


def proof_claim(prop: Property, mode: str, depth: int, outcome: str) -> dict[str, Any]:
    return {"kind": "proof", "property": prop.to_json(), "mode": mode, "depth": depth,
            "outcome": outcome}


def package(task: Task, verdict: str, claims: list[dict[str, Any]]) -> dict[str, Any]:
    return {"format": FORMAT, "design": task.hashes(), "verdict": verdict, "claims": claims}


def _replay_violation(task: Task, design: Design, prop: Property, claim: dict[str, Any]) -> str:
    where = claim["location"]
    _expect(where["file"] in task.rtl, "the location is not a design file")
    length = len(inside(task.root, where["file"]).read_text(errors="replace").splitlines())
    _expect(1 <= where["from"] <= where["to"] <= length, "the location is outside the file")
    cycles = [values(c) for c in claim["stimulus"]]
    _expect(bool(cycles), "the stimulus is empty")
    # The property counts reset as normal operation unless told otherwise, so a
    # finding must come from a run that starts in reset.
    _expect(cycles[0].get(task.reset) == 1, "the stimulus does not start in reset")
    with Simulator(task, design, [prop]) as sim:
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


def _replay_proof(task: Task, design: Design, prop: Property, claim: dict[str, Any]) -> str:
    depth = claim["depth"]
    _expect(isinstance(depth, int) and 0 < depth <= 1000, "the depth is not usable")
    outcome, _ = formal.check(task, prop, claim["mode"], depth)
    _expect(outcome in (formal.PROVEN, formal.BOUNDED), f"the solver says {outcome}")
    claimed = claim["outcome"]
    _expect(outcome == claimed, f"this is {outcome}, but the package says {claimed}")
    _expect(formal.reachable(task, prop, depth), "the property never applies, so it proves nothing")
    return f"{prop.id} is {outcome} at depth {depth}"


_KINDS: dict[str, Callable[[Task, Design, Property, dict[str, Any]], str]] = {
    "violation": _replay_violation,
    "proof": _replay_proof,
}


def _verdict(task: Task, pack: dict[str, Any], good: list[dict[str, Any]]) -> str:
    kinds = [c["kind"] for c in good]
    if pack["verdict"] == "quarantine":
        _expect("violation" in kinds, "quarantine needs a violation that replays")
        return "quarantine is backed by a violation"
    _expect(pack["verdict"] == "certify", f"unknown verdict: {pack['verdict']}")
    _expect("violation" not in kinds, "the package certifies a design it shows to be broken")
    covered = {c["property"]["clause"] for c in good if c["kind"] == "proof"}
    missing = [c.id for c in task.clauses if c.id not in covered]
    _expect(not missing, f"no proof covers: {', '.join(missing)}")
    return "every threat-model clause has a proof"


def replay(task: Task, pack: dict[str, Any]) -> Replay:
    if pack.get("format") != FORMAT:
        return Replay([Outcome("package", False, "unknown package format")])
    if pack.get("design") != task.hashes():
        return Replay([Outcome("package", False, "the evidence is for different design files")])
    design = inspect(task)
    clauses = {c.id for c in task.clauses}
    outcomes, good = [], []
    for index, claim in enumerate(pack.get("claims", [])):
        label = f"claim {index}"
        try:
            prop = Property.from_json(claim["property"])
            _expect(prop.clause in clauses, f"no such threat-model clause: {prop.clause}")
            _expect(claim["kind"] in _KINDS, f"unknown kind: {claim['kind']}")
            reason = _KINDS[claim["kind"]](task, design, prop, claim)
        except (Rejected, PropertyError, TaskError, ToolError) as exc:
            outcomes.append(Outcome(label, False, str(exc)))
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            outcomes.append(Outcome(label, False, f"malformed claim: {exc!r}"))
        else:
            outcomes.append(Outcome(label, True, reason))
            good.append(claim)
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
