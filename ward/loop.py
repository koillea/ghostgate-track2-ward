"""The whole Ward: from a task folder to a verdict whose evidence has been replayed."""

from __future__ import annotations

import json
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ward import formal
from ward.design import Design
from ward.evidence import Replay, package, proof_claim, replay, violation_claim
from ward.intake import intake
from ward.localize import causes, locate, sleeping
from ward.mine import mine
from ward.model import Model, suggest_rules
from ward.probe import Probed, instrument
from ward.props import Property, PropertyError
from ward.rules import Rule, bind, rule_from_json, rules_of
from ward.sim import Cycle, Simulator
from ward.stimulus import Player
from ward.strength import score
from ward.task import Task
from ward.tools import ToolError, cost
from ward.vectors import load_tests

SURPRISE = 500  # samples behind a guess before breaking it counts as unusual


@dataclass
class Settings:
    seconds: float = 4 * 3600
    workers: int = 4
    runs: int = 24
    run_length: int = 300
    faults: int = 60
    solver_s: int = 120
    seed: int = 1


@dataclass
class Finding:
    rule: Rule
    cycles: list[Cycle]
    cycle: int
    lines: dict[str, list[int]]


@dataclass
class Outcome:
    package: dict[str, Any]
    replay: Replay
    report: dict[str, Any]


@dataclass
class Ward:
    task: Task
    settings: Settings
    model: Model | None = None
    log: Callable[[str], None] = lambda line: None
    notes: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.started = time.monotonic()
        self.surprises: list[Finding] = []

    def left(self) -> float:
        return self.settings.seconds - (time.monotonic() - self.started)

    def note(self, line: str) -> None:
        self.notes.append(line)
        self.say(line)

    def say(self, line: str) -> None:
        self.log(f"[{time.monotonic() - self.started:6.0f}s] {line}")

    def run(self) -> Outcome:
        with tempfile.TemporaryDirectory(prefix="ward-") as tmp:
            return self._run(Path(tmp).resolve())

    # -- stages ---------------------------------------------------------------

    def _run(self, work: Path) -> Outcome:
        task, settings = self.task, self.settings
        found = intake(task)
        for problem in found.problems:
            self.note(f"intake: {problem}")
        design = found.design
        cases = load_tests(task)
        player = Player(task, design, cases, settings.seed)
        public = [c.cycles for c in cases]
        ordinary = public + [player.run(settings.run_length) for _ in range(settings.runs)]
        self.say(f"intake: {len(design.registers)} registers, {found.caught} of {found.mutants} "
                 "planted faults caught by the public tests")

        rules = rules_of(task)
        trusted = {r.id for r in rules}
        if self.model:
            rules += self._suggest(design, rules, [])

        findings, proofs, ordinary = self._settle(design, rules, trusted, public, ordinary, work)
        mined, surprises = self._mine(design, ordinary)
        proofs += mined
        kept = [rule_from_json(p["rule"]) for p in proofs]
        strength = None
        if kept and self.left() > settings.seconds * 0.3:
            strength = score(task, kept, ordinary[: len(public) + 4], settings.faults,
                             settings.workers, more=lambda: self.left() > settings.seconds * 0.25)
            self.say(f"strength: rules catch {len(strength.active - strength.missed)} of "
                     f"{len(strength.active)} faults that change an output")
            # Mined properties cost replay time, so keep only those that earn it.
            useful = set(strength.useful()) | {r.id for r in rules}
            proofs = [p for p in proofs if p["rule"]["id"] in useful]

        probed = instrument(task, work / "probe")
        leads = self._leads(probed, ordinary)
        for finding in surprises:
            found_at = causes(probed, finding.rule, finding.cycles, ordinary, settings.workers)
            finding.lines = locate(probed, found_at)
        self.surprises = [f for f in surprises if f.lines]
        confirmed = self._locate(probed, findings, trusted, ordinary, design)
        return self._judge(confirmed, proofs, leads, strength.__dict__ if strength else None)

    def _suggest(self, design: Design, known: list[Rule], missed: list[str]) -> list[Rule]:
        assert self.model
        try:
            new = suggest_rules(self.model, self.task, design, known, missed)
        except (OSError, KeyError, ValueError, IndexError) as exc:
            self.note(f"model: no answer ({exc!r})")
            return []
        self.say(f"model: suggested {len(new)} rules")
        return new

    def _settle(
        self, design: Design, rules: list[Rule], trusted: set[str], public: list[list[Cycle]],
        ordinary: list[list[Cycle]], work: Path,
    ) -> tuple[list[Finding], list[dict[str, Any]], list[list[Cycle]]]:
        """Prove or break each rule. Also returns the runs in which nothing went wrong."""
        def study(rule: Rule) -> tuple[Finding | None, dict[str, Any] | None, set[int]]:
            try:
                return self._study(design, rule, rule.id in trusted, public, ordinary,
                                   work / f"rule_{rule.id}")
            except (ToolError, PropertyError) as exc:
                self.note(f"{rule.id}: unusable ({str(exc)[:200]})")
                return None, None, set()

        with ThreadPoolExecutor(max(1, self.settings.workers // 2)) as pool:
            results = list(pool.map(study, rules))
        findings = [f for f, _, _ in results if f]
        proofs = [p for _, p, _ in results if p]
        spoiled = set().union(*(s for _, _, s in results)) if results else set()
        return findings, proofs, [r for i, r in enumerate(ordinary) if i not in spoiled]

    def _study(
        self, design: Design, rule: Rule, trusted: bool, public: list[list[Cycle]],
        ordinary: list[list[Cycle]], work: Path,
    ) -> tuple[Finding | None, dict[str, Any] | None, set[int]]:
        task, paired, prop = bind(self.task, design, rule, work)
        with Simulator(task, paired, [prop], show=()) as sim:
            broken: dict[int, int] = {}
            for index, cycles in enumerate(ordinary):
                hits = sim.run(cycles).violations.get(prop.id)
                if hits:
                    broken[index] = hits[0]
            if any(i < len(public) for i in broken):
                self.note(f"{rule.id}: fails on the public tests, so it misreads the spec; dropped")
                return None, None, set()
            if broken and not trusted:
                # Hidden trojans stay quiet in ordinary use. A suggested rule that
                # ordinary use breaks is far more likely to be a wrong rule.
                self.note(f"{rule.id}: suggested rule fails in ordinary use; dropped")
                return None, None, set()
            if broken:
                index = min(broken, key=lambda i: broken[i])
                self.say(f"{rule.id}: broken by a random run")
                found = Finding(rule, ordinary[index][: broken[index] + 1], broken[index], {})
                return found, None, set(broken)

            limit = int(max(10, min(self.settings.solver_s, self.left() / 8)))
            answer = formal.check(task, paired, prop, "prove", 20, limit)
            depth, mode = 20, "prove"
            if answer.outcome == formal.UNKNOWN:
                for depth in (60, 30, 15, 8):
                    mode = "bmc"
                    answer = formal.check(task, paired, prop, mode, depth, limit)
                    if answer.outcome != formal.UNKNOWN:
                        break
            self.say(f"{rule.id}: {answer.outcome}")
            if answer.outcome == formal.FAILED and answer.cycles:
                hits = sim.run(answer.cycles).violations.get(prop.id)
                if hits:
                    return Finding(rule, answer.cycles[: hits[0] + 1], hits[0], {}), None, set()
                self.note(f"{rule.id}: the solver's run does not fail in simulation")
                return None, None, set()
        if answer.outcome in (formal.PROVEN, formal.BOUNDED):
            if formal.reachable(task, prop, min(depth, 20), limit):
                return None, proof_claim(rule, mode, depth, answer.outcome), set()
            self.note(f"{rule.id}: never applies, so its proof is worthless; dropped")
        return None, None, set()

    def _mine(self, design: Design,
              ordinary: list[list[Cycle]]) -> tuple[list[dict[str, Any]], list[Finding]]:
        """Properties guessed from ordinary runs: proofs, and guesses the solver broke."""
        guesses = [g for scope in design.scopes for g in mine(self.task, design, scope, ordinary)]
        proofs: list[dict[str, Any]] = []
        surprises: list[tuple[int, Finding]] = []
        broken = 0

        def study(guess: tuple[Property, int]) -> formal.Answer:
            prop, _ = guess
            if self.left() < self.settings.seconds * 0.4:
                return formal.Answer(formal.UNKNOWN, "")
            return formal.check(self.task, design, prop, "prove", 10, 30)

        with ThreadPoolExecutor(max(1, self.settings.workers // 2)) as pool:
            for (prop, support), answer in zip(guesses, pool.map(study, guesses), strict=True):
                if answer.outcome == formal.PROVEN:
                    proofs.append(proof_claim(prop, "prove", 10, formal.PROVEN))
                elif answer.outcome == formal.FAILED and answer.cycles:
                    broken += 1
                    # A guess with little behind it breaks for dull reasons.
                    if support >= SURPRISE:
                        surprises.append((support, Finding(prop, answer.cycles, 0, {})))
        self.say(f"mined: {len(guesses)} guesses, {len(proofs)} proven, "
                 f"{broken} broken by the solver")
        surprises.sort(key=lambda item: -item[0])
        return proofs, [finding for _, finding in surprises[:5]]

    def _leads(self, probed: Probed, ordinary: list[list[Cycle]]) -> list[dict[str, Any]]:
        """Logic that no ordinary run wakes. Worth a look, but not evidence."""
        asleep = sleeping(probed, ordinary)
        places = {span for i in asleep for span in probed.cells[probed.watched[i]].spans
                  if span[2] - span[1] <= 3}
        self.say(f"rare logic: {len(asleep)} of {len(probed.watched)} conditions never changed")
        return [{"file": f, "from": a, "to": b} for f, a, b in sorted(places)]

    def _locate(self, probed: Probed, findings: list[Finding], trusted: set[str],
                ordinary: list[list[Cycle]], design: Design) -> list[Finding]:
        confirmed = []
        for finding in findings:
            found = causes(probed, finding.rule, finding.cycles, ordinary, self.settings.workers)
            finding.lines = locate(probed, found)
            if not finding.lines:
                if finding.rule.id not in trusted:
                    self.note(f"{finding.rule.id}: suggested rule breaks without a hidden cause; "
                              "dropped")
                    continue
                finding.lines = self._assets(design, finding.rule)
                self.note(f"{finding.rule.id}: no single cause found; pointing at the asset")
            if finding.lines:
                confirmed.append(finding)
        return confirmed

    def _assets(self, design: Design, rule: Rule) -> dict[str, list[int]]:
        """Fallback location: where the registers named in the clause are declared."""
        assets = next(c.assets for c in self.task.clauses if c.id == rule.clause)
        names = dict(zip(map(str, self.task.rtl_paths()), self.task.rtl, strict=True))
        lines: dict[str, list[int]] = {}
        for register in design.registers:
            file, _, where = register.source.split("|")[0].rpartition(":")
            if register.name in assets and file in names:
                lines.setdefault(names[file], []).append(int(where.split(".")[0]))
        return lines

    def _judge(self, findings: list[Finding], proofs: list[dict[str, Any]],
               leads: list[dict[str, Any]], strength: dict[str, Any] | None) -> Outcome:
        """Pack the evidence, replay all of it, and keep only what survives."""
        claims = [violation_claim(f.rule, f.cycles, f.cycle, f.lines) for f in findings] + proofs
        result = Replay([])
        while True:
            broken = any(c["kind"] == "violation" for c in claims)
            pack = json.loads(json.dumps(
                package(self.task, "quarantine" if broken else "certify", claims)))
            result = replay(self.task, pack, self.settings.workers)
            bad = {o.claim for o in result.outcomes if not o.ok}
            good = [c for i, c in enumerate(claims) if f"claim {i}" not in bad]
            if len(good) == len(claims):
                break
            for outcome in result.outcomes:
                if not outcome.ok:
                    self.note(f"replay: {outcome.claim} dropped: {outcome.reason}")
            claims = good
        cpu = cost()[1]
        report = {
            "verdict": pack["verdict"],
            "evidence_replays": result.ok,
            "locations": [f.lines for f in findings],
            "proofs": {p["rule"]["id"]: p["outcome"] for p in proofs},
            "rare_logic": leads,
            "unusual_behavior": [
                {"broken_guess": f.rule.to_json(), "lines": f.lines, "stimulus": f.cycles}
                for f in self.surprises],
            "notes": self.notes,
            "cost": {"wall_s": round(time.monotonic() - self.started, 1),
                     "process_cpu_s": round(cpu, 1),
                     "tokens": self.model.tokens if self.model else 0},
        }
        if strength:
            missed = strength["active"] - set().union(*strength["caught"].values())
            report["strength"] = {"faults": strength["faults"], "visible": len(strength["active"]),
                                  "visible_missed": len(missed),
                                  "caught": {k: len(v) for k, v in strength["caught"].items()}}
        return Outcome(pack, result, report)
