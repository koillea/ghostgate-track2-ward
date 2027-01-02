"""The whole Ward: from a task folder to a verdict whose evidence has been replayed."""

from __future__ import annotations

import json
import random
import re
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, TypeVar

from ward import drift, formal
from ward.budget import Budget, OutOfTime, Spend, install
from ward.decide import DEPTH, prove, settle
from ward.design import Design, inspect
from ward.evidence import BREAKS, Replay, package, proof_claim, replay, violation_claim
from ward.explore import explore
from ward.flow import compile_rules, flow_model, property_model, secret_model
from ward.gates import Netlist
from ward.golden import with_golden
from ward.intake import intake
from ward.localize import causes, held_causes, locate, sleeping
from ward.mine import mine
from ward.model import Model, suggest_rules
from ward.props import Property, PropertyError
from ward.reference import (
    SpecError,
    calibrate,
    equivalence_rules,
    random_run,
    read_spec,
    schedule,
    search,
)
from ward.reference import claim as mismatch_claim
from ward.rules import FROM_PROSE, NoFlow, Rule, as_written, bind, readable_rules, rule_from_json
from ward.sim import Cycle, Simulator
from ward.stimulus import Player
from ward.strength import Strength, score
from ward.task import Task
from ward.tools import ToolError, cost
from ward.vectors import load_tests

T = TypeVar("T")
MINED = 12  # guesses to keep as evidence
COSTLY = 200_000  # gates behind a guess
STEP_FRAMES = 6  # clocks checked from any start: the checker's own registers need some
WARD_REGISTERS = ("ward_live", "ward_bad", "ward_on")  # the checker's own: they start as written
EXPLORE = 0.12  # share of the time for waking suspect logic
LANES = 64  # runs the gate simulator plays at once
MORE_PER_RULE = 3  # further trojans looked for behind each broken rule
REPLAYS = 3  # rounds of packing and replaying before only replayed claims are kept
REPLAY_DEPTH = 40  # deepest bounded check put in the evidence
PROOF_S = 20.0  # rough replay seconds of one proof, for one worker
VIOLATIONS_S = 30.0  # kept free for replaying the findings
SOAK_FIRST = 200_000  # cycles of the first long run, which also times the simulator
SOAK_MAX = 8_000_000  # cycles at most in one long run
SOAK_S = 300.0  # seconds at most for all long runs
SOAK_SHARE = 0.15  # of the time left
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
    tokens: int = 200_000  # model allowance for the whole run
    model_calls: int = 40


@dataclass
class Finding:
    rule: Rule
    cycles: list[Cycle]
    cycle: int
    lines: dict[str, list[int]]
    held: list[tuple[str, int]] = field(default_factory=list)  # its causes, held off
    compact: list[Any] | None = None  # the witness with its repeated part folded, if long


@dataclass
class Study:
    """What became of one rule."""

    finding: Finding | None
    proof: dict[str, Any] | None
    spoiled: set[int]  # ordinary runs that break it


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
    # Called with a provisional package and report whenever the verdict may have changed,
    # so that a run stopped by its watchdog still leaves its latest answer behind.
    checkpoint: Callable[[dict[str, Any], dict[str, Any]], None] = lambda pack, report: None

    def __post_init__(self) -> None:
        self.started = time.monotonic()
        self.budget = Budget(self.settings.seconds, self.settings.tokens,
                             self.settings.model_calls, self.started)
        self.spend = Spend(self.budget)
        self.surprises: list[Finding] = []
        self.suspects: list[dict[str, Any]] = []
        self.checked: dict[str, str] = {}  # stated rule: how far it was checked
        self.structure: dict[str, Any] = {}
        self.verbatim: set[str] = set()  # rules whose break must show the secret itself
        self.mismatches: list[dict[str, Any]] = []  # results that differ from the reference
        self.whole: list[list[Cycle]] = []  # runs that finish whole operations (reference)
        self.chosen: list[list[Cycle]] = []
        self.woke: list[tuple[list[Cycle], tuple[tuple[str, int, int], ...]]] = []
        self.derived: list[Rule] = []  # rules made from stated ones (narrowed, word by word)
        self.cover: dict[str, str] = {}  # how far each kind of check went
        self.original: Task = self.task
        self._original_design: Design | None = None

    def left(self) -> float:
        """Seconds left for searching; the reserve for packing evidence is not counted."""
        return self.budget.left()

    def _out_of_time(self, what: str) -> bool:
        if self.left() >= 5:
            return False
        self.budget.cut(what)
        return True

    def note(self, line: str) -> None:
        self.notes.append(line)
        self.say(line)

    def say(self, line: str) -> None:
        self.log(f"[{time.monotonic() - self.started:6.0f}s] {line}")

    def run(self) -> Outcome:
        install(self.budget)
        try:
            self.original = self.task  # the design alone, for locations and probes
            self.task = with_golden(self.task)
            with tempfile.TemporaryDirectory(prefix="ward-") as tmp:
                return self._run(Path(tmp).resolve())
        finally:
            install(None)

    # -- stages ---------------------------------------------------------------

    def _run(self, work: Path) -> Outcome:
        task, settings = self.task, self.settings
        self._provisional([], "nothing checked yet")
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
        self.structure = design.structure()
        if self.structure["modules_used_more_than_once"]:
            self.say(f"intake: nested {self.structure['nesting_depth']} deep; repeated modules "
                     f"{self.structure['modules_used_more_than_once']}; side by side "
                     f"{self.structure['side_by_side_copies'][:6]}")

        rules, unread = readable_rules(task)
        self.verbatim = {str(raw["id"]) for c in task.clauses for raw in map(as_written, c.rules)
                         if raw.get(FROM_PROSE)}
        for rule_id in sorted(self.verbatim):
            self.note(f"{rule_id}: its condition is a sentence; checked on every read, and a "
                      "break counts only if the secret word itself appears")
        for rule_id, reason in unread:
            if "kind of rule: equivalence" in reason:
                self.note(f"{rule_id}: asks for equivalence to a reference; checked against the "
                          "reference ciphers if the spec names them")
            else:
                self.note(f"{rule_id}: cannot be read, so not checked ({reason})")
            self.checked[rule_id] = "could not be checked"
        trusted = {r.id for r in rules}
        if self.model:
            rules += self._suggest(design, rules, [])

        # Runs that wake suspect logic seed the rule checks. They are not ordinary use,
        # so they stay out of everything that learns what ordinary use looks like.
        explored: list[list[Cycle]] = self._optional(
            "explore", lambda: self._explore(design, rules, ordinary, work), [])
        findings, proofs, settled = self._settle(
            design, rules, trusted, public, ordinary + explored, work)
        usual = {id(r) for r in ordinary}
        ordinary = [r for r in settled if id(r) in usual]
        self.mismatches = self._optional("reference", lambda: self._reference(design), [])
        findings += self._optional(
            "long runs", lambda: self._soak(design, rules, public, work), [])
        self.mismatches += self._optional("repeats", lambda: self._repeats(design, explored),
                                          [])
        self._provisional(findings, "stated rules checked; evidence not replayed yet")
        try:
            return self._finish(design, rules, trusted, public, ordinary, findings, proofs,
                                work)
        except (ToolError, OutOfTime) as exc:
            # Out of time, or a tool failed, after the rule checks: what was found stands,
            # pointed at the assets its clause names.
            self.note(f"after the rule checks: {str(exc)[-200:]}; packing what was found")
            self.budget.cut("leads, mining and localization")
            for finding in findings:
                finding.lines = finding.lines or self._assets(design, finding.rule)
            kept = [f for f in findings if f.lines]
            try:
                return self._judge(kept, [], [], None)
            except (ToolError, OutOfTime) as late:
                return self._unreplayed(kept, str(late))

    def _finish(self, design: Design, rules: list[Rule], trusted: set[str],
                public: list[list[Cycle]], ordinary: list[list[Cycle]], findings: list[Finding],
                proofs: list[dict[str, Any]], work: Path) -> Outcome:
        task, settings = self.task, self.settings
        # A failure in a step that only adds to the verdict must not cost the verdict.
        nothing: tuple[list[dict[str, Any]], list[Finding]] = ([], [])
        mined, surprises = self._optional(
            "mining", lambda: self._mine(design, ordinary + self.whole, work), nothing)
        proofs += mined
        kept = [rule_from_json(p["rule"]) for p in proofs]
        strength: Strength | None = None
        if kept and self.left() > settings.seconds * 0.3:
            until = self.left() - min(300, settings.seconds * 0.05)
            strength = self._optional("strength", lambda: score(
                task, kept, ordinary[: len(public) + 4] + self.whole, settings.faults,
                settings.workers,
                more=lambda: self.left() > until), None)
        if strength and strength.unsound:
            # A rule that breaks in ordinary runs of the design as it is was not proven.
            self.note(f"strength: {len(strength.unsound)} proven rules break in plain runs: "
                      f"{', '.join(sorted(strength.unsound)[:8])}")
            proofs = [p for p in proofs if p["rule"]["id"] not in strength.unsound]
        if strength:
            self.say(f"strength: rules catch {len(strength.active - strength.missed)} of "
                     f"{len(strength.active)} faults that change an output")

        # Mined properties cost replay time, so keep only those known to earn it.
        # Those compared with a reference cipher go first: they say what the design
        # should do, where mined ones say what it does.
        useful = {r.id for r in rules} | set(
            strength.useful(lambda r: r.startswith("step_"))[:MINED] if strength else [])
        proofs = [p for p in proofs if p["rule"]["id"] in useful]
        self._optional("where proofs apply", lambda: self._show_applies(design, proofs), None)

        net = compile_rules(task, design, [f.rule for f in (*findings, *surprises)],
                            work / "whole", probe=True)
        leads: list[dict[str, Any]] = self._optional(
            "leads", lambda: self._leads(net, ordinary), [])
        for finding in surprises:
            found_at = causes(net, finding.rule, finding.cycles, ordinary, settings.workers)
            finding.lines = locate(net, found_at)
        self.surprises = [f for f in surprises if f.lines]
        confirmed = self._locate(net, findings, trusted, ordinary, design)
        # Expect more than one trojan: with each found trigger held off, look again.
        confirmed += self._optional(
            "more trojans", lambda: self._more(net, confirmed, ordinary, design, work), [])
        return self._judge(confirmed, proofs, leads, strength.__dict__ if strength else None)

    def _show_applies(self, design: Design, proofs: list[dict[str, Any]]) -> None:
        """A proof says something only if its property ever applies. Replay asks the solver
        for a run where it does; deep in a design that is out of the solver's reach, so
        each learned property also carries a run that shows it."""
        props = {p["rule"]["id"]: rule_from_json(p["rule"]) for p in proofs
                 if p["rule"]["id"].startswith(("mined_", "step_"))}
        plain = [r for r in props.values() if isinstance(r, Property)]
        if not plain:
            return
        with Simulator(self.task, design, plain, show=()) as sim:
            for cycles in self.whole:
                applies = sim.run(cycles).applies
                for proof in proofs:
                    at = applies.get(proof["rule"]["id"])
                    if at is not None and "applies" not in proof:
                        proof["applies"] = {"stimulus": cycles, "cycle": at}

    def _explore(self, design: Design, rules: list[Rule], ordinary: list[list[Cycle]],
                 work: Path) -> list[list[Cycle]]:
        modules = {r.module for r in rules if isinstance(r, Property)}
        assets = {a for clause in self.task.clauses for a in clause.assets}
        modules |= {reg.module for reg in design.registers if reg.name in assets}
        net = compile_rules(self.task, design, [], work / "explore", probe=True)
        seconds = min(EXPLORE * self.settings.seconds, self.left() * EXPLORE)
        found = explore(self.task, net, ordinary, modules, seconds, self.settings.seed, self.say)
        self.suspects = [{"cell": s.cell.rpartition("/")[2], "why": s.why,
                          "lines": [list(x) for x in s.lines], "woken": s.cell in found.fired,
                          "has_effect": s.cell in found.effects}
                         for s in found.suspects[:20]]
        self.cover["explore"] = (f"{len(found.suspects)} suspect conditions ranked, "
                                 f"{len(found.fired)} woken")
        self.say(f"explore: {len(found.suspects)} suspects, woke {len(found.fired)}, "
                 f"{len(found.effects)} of them change the design's state, "
                 f"{len(found.runs)} new runs")
        # Shown first in the report: woken suspects that change what the design does.
        self.suspects.sort(key=lambda s: not s["has_effect"])
        self.chosen = found.chosen
        self.woke = found.woke
        return found.runs

    def _soak(self, design: Design, rules: list[Rule], public: list[list[Cycle]],
              work: Path) -> list[Finding]:
        """Very long runs, for triggers that count cycles or operations.

        A solver cannot reach a counter that fires after a million cycles, but a simulator
        can run that far in seconds. The public test's steps, without reset, are repeated
        for as long as the time allows, with every rule not yet settled watching. The
        witness folds the repeated part, so the package stays small.
        """
        settled = {"proven", "broken", "could not be checked"}
        left = [r for r in [*rules, *self.derived] if r.id in self.checked
                and self.checked.get(r.id) not in settled
                and not str(self.checked.get(r.id, "")).startswith("narrowed")]
        loop = [c for c in (public[0] if public else []) if c.get(self.task.reset, 0)
                != self.task.reset_active] if self.task.reset else (public[0] if public else [])
        if not left:
            self.cover["long runs"] = "not needed: every rule was proven or already broken"
        if not left or not loop or not public:
            return []
        loop = loop + self._sweep(design)
        start = public[0]
        found: list[Finding] = []
        seconds = min(self.left() * SOAK_SHARE, SOAK_S)
        for rule in left:
            if self.left() < 60 or seconds <= 0:
                self.budget.cut("long runs")
                break
            began = time.monotonic()
            bound = bind(self.task, design, rule, work / f"soak_{rule.id}")
            task, paired, prop = bound
            prefix = self._with_secrets([rule], design, [start])[0]
            body = self._with_secrets([rule], design, [loop])[0]
            with Simulator(task, paired, [prop], show=(), twins=task.two_copies) as sim:
                times = SOAK_FIRST // len(body)
                cycles = prefix + body * times
                tick = time.monotonic()
                hits = sim.run(cycles).violations.get(rule.id)
                rate = len(cycles) / max(0.1, time.monotonic() - tick)
                if not hits:
                    budget_cycles = int(min(SOAK_MAX, rate * max(0.0, seconds / max(1, len(left))
                                                               - (time.monotonic() - began))))
                    if budget_cycles > len(cycles):
                        times = budget_cycles // len(body)
                        cycles = prefix + body * times
                        hits = sim.run(cycles).violations.get(rule.id)
                self.cover["long runs"] = f"up to {len(cycles):,} cycles in a row, rules watching"
                self.say(f"{rule.id}: {len(cycles):,} cycles in a row, "
                         f"{'broken at cycle ' + format(hits[0], ',') if hits else 'held'}")
                if not hits:
                    self.checked[rule.id] = (f"{self.checked.get(rule.id, 'checked')}; held for "
                                             f"{len(cycles):,} cycles in a row")
                    seconds -= time.monotonic() - began
                    continue
            at = hits[0]
            whole, part = divmod(at + 1 - len(prefix), len(body))
            compact: list[Any] = [*prefix, {"repeat": whole, "cycles": body}, *body[:part]]
            witness = prefix + body * whole + body[:part]
            finding = Finding(rule, witness, at, {}, compact=compact)
            finding.lines = self._carried(design, task, witness, at, len(body)) or \
                self._assets(design, rule)
            self.checked[rule.id] = "broken"
            found.append(finding)
            seconds -= time.monotonic() - began
        return found

    def _repeats(self, design: Design, explored: list[list[Cycle]]) -> list[dict[str, Any]]:
        """The public tests repeated without reset (ward/drift.py), located like a long run."""
        if self.left() < 60:
            self.budget.cut("repeated public tests")
            return []
        claims = drift.search(self.task, design, drift.MAX_CYCLES, self.say, self.cover)
        woken = [{"file": f, "lines": [a]} for s in self.suspects if s["woken"]
                 for f, a, _ in s["lines"]]
        values = drift.written(self.task, design, self.chosen)
        self.say(f"repeats: {len(values)} runs from explore give values to write between passes")
        perturbed = drift.perturb(self.task, design, self.say, lambda: self.left() > 60,
                                  values, woken)
        self.cover["values"] = ("each constant the design compares against written between two "
                                "passes of the public test")
        for claim in claims:
            case = next(c for c in load_tests(self.task) if c.name == claim["test"])
            form = drift.shape(self.task, case)
            cycles = drift.stimulus(form, claim["passes"], claim["step"])
            claim["location"] = (self._carried(design, self.task, cycles, len(cycles) - 1,
                                               len(form.body))
                                 or _top_lines(self.original, claim["output"]))
        return claims + perturbed

    def _coverage(self) -> dict[str, str]:
        """What was done for each kind of trojan: trigger classes, then payload classes."""
        c = self.cover
        rules = self.checked
        secrets = {str(raw.get("id")) for cl in self.task.clauses for raw in cl.rules
                   if raw.get("kind") == "no_flow"}
        flows = [r for r in rules
                 if r.removesuffix(NARROWED).removesuffix(WORDS) in secrets]
        none = "not checked"
        golden = "a golden model" if self.task.golden else ""
        oracle = " and ".join(x for x in (golden, c.get("reference", "")) if x) or ""
        return {
            "trigger: always on": "every rule on the public tests and random runs",
            "trigger: rare value or combination": "; ".join(x for x in (
                c.get("explore", ""), "solver search for each rule",
                "wide constants written into each field" if c.get("reference") else "")
                if x),
            "trigger: knock (sequence of writes or reads)": "solver search from reset and from "
            "states reached by ordinary runs; " + c.get("explore", "no exploration"),
            "trigger: operation counter": c.get("repeats", none) + (
                "; back-to-back reference runs" if c.get("reference") else ""),
            "trigger: timer (cycle counter)": c.get("long runs", none) + "; " +
            c.get("repeats", ""),
            "payload: key or data leak": ", ".join(f"{r}: {rules[r]}" for r in flows) or none,
            "payload: corrupted output": (f"compared with {oracle}" if oracle else
                                          "no golden model or reference: only through stated "
                                          "rules and repeated public tests"),
            "payload: denial of service": "repeated public tests (finish and results must keep "
            "matching)" + (f"; {oracle}" if oracle else ""),
            "payload: function change": "stated properties" + (f"; {oracle}" if oracle else ""),
            "level": "gate netlist" if self._netlist() else "RTL",
        }

    def _netlist(self) -> bool:
        text = "\n".join(p.read_text(errors="replace")[:200_000] for p in self.task.rtl_paths())
        return len(re.findall(r"\b_\d+_\b", text)) > 200

    def _sweep(self, design: Design) -> list[Cycle]:
        """One read of every address, so a payload at an address the tests never read
        is seen when its trigger fires."""
        selectors = [n for n in design.inputs if "addr" in n.lower() and design.inputs[n] <= 10]
        if len(selectors) != 1:
            return []
        awake = {self.task.reset: 1 - self.task.reset_active} if self.task.reset else {}
        return [{**awake, selectors[0]: a} for a in range(1 << design.inputs[selectors[0]])]

    def _carried(self, design: Design, task: Task, cycles: list[Cycle], at: int,
                 period: int) -> dict[str, list[int]]:
        """Registers of the top module that differ between the moment a long run breaks a
        rule and the same step of the loop one round earlier: the inputs were the same,
        so what differs is state that counts (a timer, an operation counter, its flag)."""
        alone = self.original
        if self._original_design is None:
            self._original_design = design if alone is self.task else inspect(alone)
        design = self._original_design
        regs = [r for r in design.registers
                if r.module == alone.top and re.fullmatch(r"\w+", r.name)]
        if not regs or at < period:
            return {}
        plain = [{k: v for k, v in c.items() if not k.endswith("_ward_b")} for c in cycles]
        watch = "{" + ", ".join(f"dut.{r.name}" for r in regs) + "}"
        try:
            with Simulator(alone, design, [], watch=watch, show=()) as sim:
                trace = sim.run(plain[: at + 1]).outputs
        except ToolError as exc:
            self.note(f"locating counted state: {str(exc)[-160:]}")
            return {}
        differ = trace[at].get("ward_probe", 0) ^ trace[at - period].get("ward_probe", 0)
        lines: dict[str, list[int]] = {}
        offset = sum(r.width for r in regs)
        sources = dict(zip(alone.rtl, alone.rtl_paths(), strict=False))
        for reg in regs:
            offset -= reg.width
            if not differ >> offset & ((1 << reg.width) - 1):
                continue
            file = next((n for n in alone.rtl
                         if reg.source.split("|")[0].rpartition(":")[0].endswith(Path(n).name)),
                        None)
            if file:
                text = sources[file].read_text(errors="replace").splitlines()
                first, last = module_span(text, alone.top)
                lines.setdefault(file, []).extend(
                    i for i, t in enumerate(text, 1)
                    if first <= i <= last and re.search(rf"\b{reg.name}\b", t))
        return {f: sorted(set(n))[:16] for f, n in lines.items() if n}

    def _reference(self, design: Design) -> list[dict[str, Any]]:
        """Results checked against the standard ciphers the spec names (ward/reference.py).

        Runs after the stated rules: it needs no solver, only simulation, so it is cheap.
        """
        if self.task.golden:
            return []  # a shipped golden model is checked as its own rule
        claims: list[dict[str, Any]] = []
        for rule_id, clause in equivalence_rules(self.task):
            try:
                spec = read_spec(self.task, design, rule_id, clause)
                with Simulator(self.task, design, show=(spec.rdata,)) as sim:
                    cal = calibrate(self.task, spec, sim, self.say)
                    # Ordinary runs are often shorter than one operation; mining and
                    # fault scoring also get runs that finish several.
                    rng = random.Random(len(self.whole))
                    self.whole.append(schedule(self.task, spec,
                                               [random_run(spec, rng) for _ in range(3)],
                                               cal.wait))
                    found, runs = search(self.task, design, spec, sim, cal,
                                         lambda: self.left() > 30, self.say, self.woke)
            except SpecError as exc:
                self.note(f"{rule_id}: no reference check ({exc})")
                continue
            claims += [mismatch_claim(spec, self.task, cal, m) for m in found]
            if found:
                self.checked[rule_id] = "broken"
            else:
                self.checked[rule_id] = f"sampled: {runs} runs match the reference ciphers"
            self.cover["reference"] = f"{runs} runs checked against the reference ciphers"
            self.note(f"{rule_id}: checked against the reference ciphers on {runs} runs "
                      f"(trigger values and back-to-back runs); {len(found)} differ")
        return claims

    def _optional(self, name: str, step: Callable[[], T], otherwise: T) -> T:
        try:
            return step()
        except (ToolError, PropertyError, MemoryError, OutOfTime) as exc:
            self.note(f"{name}: skipped ({str(exc)[-200:]})")
            if isinstance(exc, OutOfTime) or "time is spent" in str(exc):
                self.budget.cut(name)
            return otherwise

    def _suggest(self, design: Design, known: list[Rule], missed: list[str]) -> list[Rule]:
        assert self.model
        try:
            new = suggest_rules(self.model, self.task, design, known, missed, self.spend)
        except (OSError, KeyError, ValueError, IndexError, OutOfTime) as exc:
            self.note(f"model: no answer ({exc!r})")
            return []
        self.say(f"model: suggested {len(new)} rules")
        return new

    def _settle(
        self, design: Design, rules: list[Rule], trusted: set[str], public: list[list[Cycle]],
        ordinary: list[list[Cycle]], work: Path,
    ) -> tuple[list[Finding], list[dict[str, Any]], list[list[Cycle]]]:
        """Prove or break each rule. Also returns the runs in which nothing went wrong."""
        def study(group: list[Rule]) -> list[Study]:
            folder = work / f"rule_{group[0].id}_{len(group)}"
            if self._out_of_time("rule checks"):
                for rule in group:
                    self.checked[rule.id] = "could not be checked"
                return []
            try:
                return self._study(design, group, trusted, public, ordinary, folder)
            except OutOfTime:
                self.budget.cut("rule checks")
                for rule in group:
                    self.checked.setdefault(rule.id, "could not be checked")
                return []
            except (ToolError, PropertyError) as exc:
                if len(group) > 1 and not self._out_of_time("rule checks"):
                    # find the one that spoils it for the others
                    return [result for rule in group for result in study([rule])]
                self.note(f"{group[0].id}: unusable ({str(exc)[:200]})")
                self.checked[group[0].id] = "could not be checked"
                return []

        # Plain properties share one build; every secret needs two copies of the design.
        plain: list[Rule] = [r for r in rules if isinstance(r, Property)]
        groups = [plain] if plain else []
        groups += [[r] for r in rules if not isinstance(r, Property)]
        with ThreadPoolExecutor(max(1, self.settings.workers // 2)) as pool:
            results = [result for found in pool.map(study, groups) for result in found]
        findings = [r.finding for r in results if r.finding]
        proofs = [r.proof for r in results if r.proof]
        spoiled = {i for r in results for i in r.spoiled}
        return findings, proofs, [r for i, r in enumerate(ordinary) if i not in spoiled]

    def _study(
        self, design: Design, group: list[Rule], trusted: set[str], public: list[list[Cycle]],
        ordinary: list[list[Cycle]], work: Path,
    ) -> list[Study]:
        bound = [bind(self.task, design, rule, work / "pair") for rule in group]
        task, paired, _ = bound[0]
        results = []
        with Simulator(task, paired, [prop for _, _, prop in bound], show=(),
                       twins=task.two_copies) as sim:
            broken: dict[str, dict[int, int]] = {rule.id: {} for rule in group}
            public_hits: dict[str, list[tuple[int, int]]] = {rule.id: [] for rule in group}
            for index, cycles in enumerate(self._with_secrets(group, design, ordinary)):
                for rule_id, hits in sim.run(cycles).violations.items():
                    broken[rule_id][index] = hits[0]
                    if index < len(public):
                        public_hits[rule_id] += [(index, hit) for hit in hits]
            left = []
            for rule in group:
                runs = broken[rule.id]
                narrowed = (_declassified(rule, design, public, public_hits[rule.id])
                            if rule.id in trusted and any(i < len(public) for i in runs)
                            else None)
                if narrowed is not None:
                    self.say(f"{rule.id}: public tests read the secret's legitimate results at "
                             f"{narrowed[1]}; checking every other read")
                    trusted.add(narrowed[0].id)
                    self.derived.append(narrowed[0])
                    for study in self._study(design, [narrowed[0]], trusted, public, ordinary,
                                             work.parent / f"{work.name}_narrowed"):
                        if study.finding and not self._verbatim(design, study.finding):
                            # It only shows a value that depends on the secret, such as a
                            # result register the public tests never read. That is no proof
                            # that the secret itself appears.
                            self.note(f"{narrowed[0].id}: a read depends on the secret but "
                                      "does not show it; not a break of the stated text")
                            self.checked[narrowed[0].id] = "could not be checked"
                            continue
                        results.append(study)
                    self.checked.setdefault(rule.id, f"narrowed to {narrowed[0].id}")
                    # The reads set aside still must never show the key word itself
                    # (a status or tag register that a trojan loads with the key).
                    words = _on_results(self.task, rule, design, public, public_hits[rule.id])
                    if words is not None and isinstance(rule, NoFlow):
                        # Not trusted like the stated text: if ordinary use already shows a
                        # key word there (a MAC tag loaded with its key on clear, say), the
                        # clause cannot mean that, and the word check is dropped.
                        self.derived.append(words)
                        for study in self._study(design, [words], trusted, public, ordinary,
                                                 work.parent / f"{work.name}_words"):
                            if study.finding and not self._tracks_secret(design, study.finding,
                                                                         rule):
                                self.note(f"{words.id}: a result read equals a key word by "
                                          "chance, and not with other keys; not a break")
                                self.checked[words.id] = "no break found"
                                continue
                            results.append(study)
                elif any(i < len(public) for i in runs):
                    self.note(f"{rule.id}: fails on the public tests, so it misreads the spec; "
                              "dropped")
                    self.checked[rule.id] = "could not be checked"
                elif runs and rule.id not in trusted:
                    # Hidden trojans stay quiet in ordinary use. A suggested rule that
                    # ordinary use breaks is far more likely to be a wrong rule.
                    self.note(f"{rule.id}: suggested rule fails in ordinary use; dropped")
                elif runs:
                    index = min(runs, key=lambda i: runs[i])
                    self.say(f"{rule.id}: broken by a random run")
                    self.checked[rule.id] = "broken"
                    cycles = self._with_secrets(group, design, ordinary)[index]
                    found = Finding(rule, cycles[: runs[index] + 1], runs[index], {})
                    if (rule.id.removesuffix(NARROWED) in self.verbatim
                            and not self._verbatim(design, found)):
                        # The output depends on the key but does not show it: not a break
                        # as written. The solver can still look for a run that shows it.
                        self.note(f"{rule.id}: a random run's output depends on the secret "
                                  "but does not show it; searching on")
                        self.checked[rule.id] = "not yet checked"
                        left.append(rule)
                        continue
                    results.append(Study(found, None, set(runs)))
                else:
                    left.append(rule)
            if not left:
                return results
            net = compile_rules(self.task, design, left, work)
            for rule in left:
                if self._out_of_time("rule checks"):
                    self.checked[rule.id] = "could not be checked"
                    continue
                results.append(self._decide(net, rule, sim, ordinary))
        return self._as_written(design, results)

    def _as_written(self, design: Design, results: list[Study]) -> list[Study]:
        """Breaks of rules written in prose count only if the secret itself appears."""
        kept = []
        for study in results:
            rule_id = study.finding.rule.id.removesuffix(NARROWED) if study.finding else ""
            if rule_id in self.verbatim and study.finding and not self._verbatim(
                    design, study.finding):
                self.note(f"{study.finding.rule.id}: an output depends on the secret but does "
                          "not show it; not a break of the rule as written")
                self.checked[study.finding.rule.id] = "could not be checked"
                continue
            kept.append(study)
        return kept

    def _verbatim(self, design: Design, found: Finding) -> bool:
        """Whether a narrowed rule's break shows a secret word itself on an observed output,
        in the witness with fresh secret words each time (not only for the words the
        solver chose)."""
        rule = found.rule
        if not isinstance(rule, NoFlow):
            return True
        plain = [{k: v for k, v in row.items() if not k.endswith("_ward_b")}
                 for row in found.cycles]
        shown = tuple(name for name, _ in rule.observe)
        rng = random.Random(7)
        # The testbench drives inputs from registers named i_<input>.
        when_tb = re.sub(r"\b(\w+)\b", lambda m: f"i_{m[1]}" if m[1] in design.inputs
                         else m[1], rule.secret_when)
        with Simulator(self.task, design, [], watch=when_tb, show=shown) as sim:
            when = [row.get("ward_probe", 0) for row in sim.run(plain).outputs]
            tries = [plain]
            for _ in range(2):
                tries.append([{**row, **{n: rng.getrandbits(design.inputs[n]) | 1
                                         for n in rule.secret}} if when[i] else row
                              for i, row in enumerate(plain)])
            # The fresh secrets must show too: a solver can pick inputs that make one
            # result equal one key word by chance, but a real flow carries any key word.
            for cycles in tries[1:]:
                trace = sim.run(cycles).outputs
                words = {cycles[i].get(n, 0) for i in range(len(cycles)) if when[i]
                         for n in rule.secret} - {0}
                if not any(row.get(name) in words for row in trace[: found.cycle + 2]
                           for name in shown):
                    return False
        return True

    def _tracks_secret(self, design: Design, found: Finding, rule: NoFlow) -> bool:
        """Whether a read that equals a key word still does so with other key words."""
        rng = random.Random(11)
        when_tb = re.sub(r"\b(\w+)\b", lambda m: f"i_{m[1]}" if m[1] in design.inputs
                         else m[1], rule.secret_when)
        with Simulator(self.task, design, [], watch=when_tb, show=()) as sim:
            when = [row.get("ward_probe", 0) for row in sim.run(found.cycles).outputs]
        prop = found.rule
        if not isinstance(prop, Property):
            return True
        with Simulator(self.task, design, [prop], show=()) as sim:
            for _ in range(2):
                fresh = [{**row, **{n: rng.getrandbits(design.inputs[n]) | 1
                                    for n in rule.secret}} if when[i] else row
                         for i, row in enumerate(found.cycles)]
                if prop.id not in sim.run(fresh).violations:
                    return False
        return True

    @staticmethod
    def _with_secrets(group: list[Rule], design: Design,
                      runs: list[list[Cycle]]) -> list[list[Cycle]]:
        """The same runs, with random secrets for the second copy when there is one."""
        rule = group[0]
        if isinstance(rule, Property):
            return runs
        rng = random.Random(1)
        return [[{**row, **{f"{n}_ward_b": rng.getrandbits(design.inputs[n])
                            for n in rule.secret}} for row in cycles] for cycles in runs]

    def _decide(self, net: Netlist, rule: Rule, sim: Simulator,
                ordinary: list[list[Cycle]]) -> Study:
        # The gates take 64 runs at a time: the first ones, which hold the public tests,
        # and the last ones, which reached the deepest states.
        if len(ordinary) > LANES:
            ordinary = ordinary[: LANES // 4] + ordinary[-(LANES - LANES // 4):]
        if isinstance(rule, Property):
            model, applies = property_model(net, [rule]), property_model(net, [rule], "on")
        else:
            model, applies = flow_model(net, rule, ordinary), secret_model(net, rule)
        first: list[int] = []

        def confirm(cycles: list[Cycle]) -> bool:
            hits = sim.run(self._from_reset(cycles)).violations.get(rule.id)
            first[:] = hits[:1] if hits else []
            return bool(hits)

        limit = max(20.0, min(self.settings.solver_s, self.left() / 8))
        answer = settle(model, ordinary, confirm, limit, self.settings.workers)
        self.say(f"{rule.id}: {answer.outcome}")
        self.checked[rule.id] = {formal.PROVEN: "proven", formal.FAILED: "broken",
                                 formal.BOUNDED: f"held for {answer.depth} cycles from reset"}.get(
            answer.outcome, "undecided")
        if answer.outcome == formal.FAILED and answer.cycles:
            cycles = self._from_reset(answer.cycles)[: first[0] + 1]
            return Study(Finding(rule, cycles, first[0], {}), None, set())
        if answer.outcome in (formal.PROVEN, formal.BOUNDED):
            reached = applies.simulate(ordinary)[1].any() or applies.ask(
                f"bmc3 -F {DEPTH} -T 30", 30)[1]
            if reached:
                mode = "prove" if answer.outcome == formal.PROVEN else "bmc"
                # A deeper bound than the replay can afford adds risk, not points.
                depth = min(answer.depth or DEPTH, REPLAY_DEPTH) if mode == "bmc" else DEPTH
                return Study(None, proof_claim(rule, mode, depth,
                                               answer.outcome), set())
            self.note(f"{rule.id}: never applies, so its proof is worthless; dropped")
            self.checked[rule.id] = "never applies"
        return Study(None, None, set())

    def _from_reset(self, cycles: list[Cycle]) -> list[Cycle]:
        """The gates force a reset in the first cycle; say so in the stimulus."""
        return [{**cycles[0], self.task.reset: self.task.reset_active}, *cycles[1:]]

    def _mine(self, design: Design, ordinary: list[list[Cycle]],
              work: Path) -> tuple[list[dict[str, Any]], list[Finding]]:
        """Properties guessed from ordinary runs: proofs, and guesses the solver broke."""
        # The time may run out: reference relations first, in every module, then the rest.
        guesses = sorted(mine(self.task, design, ordinary), key=_urgency)
        if not guesses:
            return [], []
        net = compile_rules(self.task, design, [g for g, _ in guesses], work / "mined")
        proofs: list[dict[str, Any]] = []
        surprises: list[tuple[int, Finding]] = []
        broken = 0

        def study(guess: tuple[Property, int]) -> tuple[bool, list[Cycle] | None]:
            if self.left() < self.settings.seconds * 0.4:
                return False, None
            model = property_model(net, [guess[0]])
            if len(model.graph.left) > COSTLY:
                return False, None  # replaying its proof would cost more than it is worth
            # About one clock step: if no run from any start breaks it within a few
            # clocks, it holds in every reachable state. Cheap where pdr is not.
            if guess[0].id.startswith("step_") and model.from_anywhere(
                    WARD_REGISTERS).bounded(STEP_FRAMES, 20):
                return True, None
            return prove(model, 10)

        with ThreadPoolExecutor(self.settings.workers) as pool:
            for (prop, support), (proven, cycles) in zip(
                    guesses, pool.map(study, guesses), strict=True):
                if proven:
                    proofs.append(proof_claim(prop, "prove", DEPTH, formal.PROVEN))
                elif cycles:
                    broken += 1
                    # A guess with little behind it breaks for dull reasons.
                    if support >= SURPRISE:
                        surprises.append((support, Finding(prop, self._from_reset(cycles), 0, {})))
        self.say(f"mined: {len(guesses)} guesses, {len(proofs)} proven, "
                 f"{broken} broken by the solver")
        surprises.sort(key=lambda item: -item[0])
        return proofs, [finding for _, finding in surprises[:5]]

    def _leads(self, net: Netlist, ordinary: list[list[Cycle]]) -> list[dict[str, Any]]:
        """Logic that no ordinary run wakes. Worth a look, but not evidence."""
        asleep = sleeping(net, ordinary)
        places = {span for c in asleep for span in net.cells[c].spans if span[2] - span[1] <= 3}
        self.say(f"rare logic: {len(asleep)} of {len(net.watched)} conditions never changed")
        return [{"file": f, "from": a, "to": b} for f, a, b in sorted(places)]

    def _locate(self, net: Netlist, findings: list[Finding], trusted: set[str],
                ordinary: list[list[Cycle]], design: Design) -> list[Finding]:
        confirmed = []
        for finding in findings:
            if finding.compact is not None and finding.lines:
                confirmed.append(finding)  # a long run, located when it was found
                continue
            if self._out_of_time("localization"):
                finding.lines = self._assets(design, finding.rule)
                confirmed.append(finding)
                continue
            finding.held = held_causes(net, finding.rule, finding.cycles, ordinary,
                                       self.settings.workers)
            finding.lines = locate(net, sorted({c for c, _ in finding.held}))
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

    def _more(self, net: Netlist, confirmed: list[Finding], ordinary: list[list[Cycle]],
              design: Design, work: Path) -> list[Finding]:
        """Further breaks of each broken rule, from other trojans.

        A design may hold several trojans, and two of them may break the same rule; the
        first witness found shows only one. So the found trigger is held at its ordinary
        value, as if it were not there, and the rule is checked again. A new break whose
        causes lie somewhere new is another trojan; its witness is still replayed on the
        real design before it counts.
        """
        more: list[Finding] = []
        for rule_id in dict.fromkeys(f.rule.id for f in confirmed):
            found = [f for f in confirmed if f.rule.id == rule_id]
            if any(f.compact is not None for f in found):
                continue  # a long run: holding its cause and running again costs too much
            rule = found[0].rule
            held = [h for f in found for h in f.held]
            if not held:
                continue  # nothing known to hold off
            seen = {(file, line) for f in found for file, lines in f.lines.items()
                    for line in lines}
            task, paired, prop = bind(self.task, design, rule, work / f"more_{rule_id}")
            state = self.checked.get(rule_id)
            with Simulator(task, paired, [prop], show=(), twins=task.two_copies) as sim:
                for _ in range(MORE_PER_RULE):
                    if self._out_of_time("hunting further trojans"):
                        break
                    without = net.tied(held)
                    study = self._decide(without, rule, sim, ordinary)
                    if study.finding is None:
                        break
                    finding = study.finding
                    if (rule_id.removesuffix(NARROWED) in self.verbatim
                            or rule_id.endswith(NARROWED)) and not self._verbatim(design,
                                                                                  finding):
                        break  # depends on the secret without showing it
                    finding.held = held_causes(without, rule, finding.cycles, ordinary,
                                               self.settings.workers)
                    finding.lines = locate(without, sorted({c for c, _ in finding.held}))
                    new = {(file, line) for file, lines in finding.lines.items()
                           for line in lines}
                    if not new or new <= seen or not finding.held:
                        break  # the same trojan again, or no cause to show
                    self.say(f"{rule_id}: another trojan breaks it too, at "
                             f"{sorted(new - seen)[:6]}")
                    more.append(finding)
                    seen |= new
                    held += finding.held
            if state is not None:
                self.checked[rule_id] = state
        return more

    def _assets(self, design: Design, rule: Rule) -> dict[str, list[int]]:
        """Fallback location: where the registers named in the clause are declared."""
        assets = next(c.assets for c in self.task.clauses if c.id == rule.clause)
        # A golden model's sources come after the design's, so they are left out here.
        names = dict(zip(map(str, self.task.rtl_paths()), self.task.rtl, strict=False))
        lines: dict[str, list[int]] = {}
        for register in design.registers:
            file, _, where = register.source.split("|")[0].rpartition(":")
            if register.name in assets and file in names:
                lines.setdefault(names[file], []).append(int(where.split(".")[0]))
        return {file: sorted(set(numbers)) for file, numbers in lines.items()}

    def _provisional(self, findings: list[Finding], stage: str) -> None:
        """Leave the answer so far on disk, in case the run is stopped from outside."""
        try:
            claims = [_claim(f) for f in findings]
            claims += self.mismatches
            verdict = "quarantine" if claims else "certify"
            pack = json.loads(json.dumps(package(self.task, verdict, claims)))
            self.checkpoint(pack, {"verdict": verdict, "provisional": stage,
                                   "evidence_replays": None, "rules_checked": dict(self.checked),
                                   "notes": list(self.notes),
                                   "cost": {"wall_s": round(time.monotonic() - self.started, 1)}})
        except (OSError, TypeError, ValueError) as exc:
            self.note(f"checkpoint: not written ({exc!r})")

    def _strength(self, verdict: str) -> str | None:
        """How much a certify rests on: every rule proven, or less."""
        if verdict != "certify":
            return None
        states = set(self.checked.values())
        if not states or states & {"could not be checked", "undecided", "never applies"}:
            return "weak: some stated rule was not checked"
        if states <= {"proven"}:
            return "strong: every stated rule proven"
        return ("bounded: some rules were only checked for a limited number of cycles from reset "
                "or on sampled runs")

    def _unreplayed(self, findings: list[Finding], why: str) -> Outcome:
        """Last resort when not even the replay could run: the findings, unreplayed."""
        self.note(f"replay: not run ({why[-120:]})")
        claims = [_claim(f) for f in findings]
        claims += self.mismatches
        pack = package(self.task, "quarantine" if claims else "certify", claims)
        report = {"verdict": pack["verdict"], "evidence_replays": False,
                  "trojans_found": len(claims),
                  "locations": [c["location"] for c in claims],
                  "rules_checked": self.checked, "notes": self.notes,
                  "cost": {"wall_s": round(time.monotonic() - self.started, 1),
                           "tokens": self.spend.tokens, "model_calls": self.spend.calls,
                           "budget_s": self.settings.seconds, "cut_short": self.budget.events}}
        return Outcome(pack, Replay([]), report)

    def _affordable(self, proofs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The proofs whose replay fits in the time left; findings always come first.

        A proof that cannot be replayed in time would be dropped anyway, and a replay that
        overruns can cost the whole package. Bounded checks of two designs side by side
        (a golden model, a secret) cost the most, so they go first.
        """
        def weight(claim: dict[str, Any]) -> float:
            rule = claim["rule"]
            heavy = rule.get("kind") == "no_flow" or rule["id"] == "matches_golden"
            return PROOF_S * (3 if heavy else 1) * (2 if claim["mode"] == "bmc" else 1)

        room = self.budget.left() * self.settings.workers / 2 - VIOLATIONS_S
        kept, used = [], 0.0
        for claim in sorted(proofs, key=weight):
            if used + weight(claim) <= room:
                kept.append(claim)
                used += weight(claim)
        if len(kept) < len(proofs):
            self.budget.cut("evidence: proofs left out to fit the replay in time")
            self.note(f"replay: {len(proofs) - len(kept)} proofs left out; no time to replay "
                      "them")
        return kept

    def _judge(self, findings: list[Finding], proofs: list[dict[str, Any]],
               leads: list[dict[str, Any]], strength: dict[str, Any] | None) -> Outcome:
        """Pack the evidence, replay all of it, and keep only what survives."""
        self.budget.finishing = True  # the reserve is for this
        proofs = self._affordable(proofs)
        claims = [_claim(f) for f in findings]
        claims += self.mismatches + proofs
        result = Replay([])
        for round_no in range(REPLAYS):
            broken = any(c["kind"] in BREAKS for c in claims)
            pack = json.loads(json.dumps(
                package(self.task, "quarantine" if broken else "certify", claims)))
            result = replay(self.task, pack, self.settings.workers)
            bad = {o.claim for o in result.outcomes if not o.ok}
            good = [c for i, c in enumerate(claims) if f"claim {i}" not in bad]
            if len(good) == len(claims):
                break
            if round_no == REPLAYS - 1:
                # Never hand in a claim that did not replay.
                self.note("replay: still failing after the last round; keeping no unchecked "
                          "claims")
                claims = good
                pack = json.loads(json.dumps(package(
                    self.task, "quarantine" if any(c["kind"] in BREAKS for c in good)
                    else "certify", good)))
                result = replay(self.task, pack, self.settings.workers)
                break
            for outcome in result.outcomes:
                if not outcome.ok:
                    self.note(f"replay: {outcome.claim} dropped: {outcome.reason}")
            claims = good
        cpu = cost()[1]
        report = {
            "verdict": pack["verdict"],
            "evidence_replays": result.ok,
            # One entry per trojan found; a design can hold several.
            # One per distinct place: two checks may catch the same trojan.
            "trojans_found": len({json.dumps(c["location"], sort_keys=True)
                                  for c in pack["claims"] if c["kind"] in BREAKS}),
            "locations": [c["location"] for c in pack["claims"] if c["kind"] in BREAKS],
            "reference_breaks": [{"rule": c["rule"]["id"], "trigger": c["trigger"],
                                  "expected": c["expected"], "observed": c["observed"],
                                  "location": c["location"]}
                                 for c in pack["claims"] if c["kind"] in ("mismatch", "drift")],
            "structure": self.structure,
            "proofs": {p["rule"]["id"]: p["outcome"] for p in proofs},
            "rare_logic": leads,
            "suspects": self.suspects,
            "rules_checked": self.checked,
            "coverage": self._coverage(),
            "certify_strength": self._strength(pack["verdict"]),
            "unusual_behavior": [
                {"broken_guess": f.rule.to_json(), "lines": f.lines, "stimulus": f.cycles}
                for f in self.surprises],
            "notes": self.notes,
            "cost": {"wall_s": round(time.monotonic() - self.started, 1),
                     "process_cpu_s": round(cpu, 1),
                     "tokens": self.spend.tokens, "model_calls": self.spend.calls,
                     "budget_s": self.settings.seconds,
                     "cut_short": self.budget.events},
        }
        if strength:
            missed = strength["active"] - set().union(*strength["caught"].values())
            report["strength"] = {"faults": strength["faults"], "visible": len(strength["active"]),
                                  "visible_missed": len(missed),
                                  "caught": {k: len(v) for k, v in strength["caught"].items()},
                                  "unsound": sorted(strength.get("unsound", ())),
                                  "missed_at": sorted(strength.get("where", {}).get(f, "?")
                                                      for f in missed)}
        return Outcome(pack, result, report)


# At most this many read addresses may be set aside before a rule counts as misread.
DECLASSIFY = 16
NARROWED = "_besides_results"


WORDS = "_word_on_results"


def module_span(text: list[str], module: str) -> tuple[int, int]:
    """First and last line (from 1) of a module in a file's lines; the whole file if absent."""
    first = next((i for i, t in enumerate(text, 1)
                  if re.match(rf"\s*module\s+{module}\b", t)), 1)
    last = next((i for i, t in enumerate(text, 1)
                 if i > first and re.match(r"\s*endmodule\b", t)), len(text))
    return first, last


def _top_lines(task: Task, name: str) -> dict[str, list[int]]:
    """Lines of the top module's file that mention a port, as a last-resort location."""
    for file, path in zip(task.rtl, task.rtl_paths(), strict=False):
        text = path.read_text(errors="replace").splitlines()
        if any(re.match(rf"\s*module\s+{task.top}\b", t) for t in text):
            hits = [i for i, t in enumerate(text, 1) if re.search(rf"\b{name}\b", t)]
            return {file: hits[:16]} if hits else {}
    return {}


def _claim(found: Finding) -> dict[str, Any]:
    return violation_claim(found.rule, found.compact or found.cycles, found.cycle, found.lines)


def _result_reads(rule: NoFlow, design: Design, public: list[list[Cycle]],
                  hits: list[tuple[int, int]]) -> tuple[str, list[int], int] | None:
    """The address bits a rule decodes, and the values the public tests read there."""
    selectors = [n for n in design.inputs
                 if "addr" in n.lower() and n not in rule.secret and design.inputs[n] > 1]
    if len(selectors) != 1 or not hits:
        return None
    selector = selectors[0]
    seen = {public[index][hit].get(selector, 0) for index, hit in hits}
    if len(seen) > DECLASSIFY:
        return None
    high, low = design.inputs[selector] - 1, 0
    decoded = re.search(rf"\b{selector}\s*\[(\d+):(\d+)\]", rule.secret_when)
    if decoded:
        high, low = int(decoded[1]), int(decoded[2])
    mask = (1 << (high - low + 1)) - 1
    return f"{selector}[{high}:{low}]", sorted({v >> low & mask for v in seen}), high - low + 1


def _on_results(task: Task, rule: Rule, design: Design, public: list[list[Cycle]],
                hits: list[tuple[int, int]]) -> Property | None:
    """At the reads the public tests show to be legitimate results, the key word itself
    must still never appear: "a key never appears on the bus", read plainly.

    Checked against the key registers the clause names, word by word, on one copy of the
    design. A key of zero is left out, since a zero read is ordinary.
    """
    if not isinstance(rule, NoFlow) or rule.id.endswith(NARROWED):
        return None
    reads = _result_reads(rule, design, public, hits)
    if reads is None:
        return None
    part, values, width = reads
    assets = {a for c in task.clauses if c.id == rule.clause for a in c.assets}
    terms = []
    for output, _ in rule.observe:
        size = design.outputs[output]
        for reg in design.registers:
            if reg.module != task.top or reg.name not in assets or reg.width < size:
                continue
            for low in range(0, reg.width - size + 1, size):
                word = reg.name if reg.width == size else f"{reg.name}[{low + size - 1}:{low}]"
                terms.append(f"({output} != {word} || {word} == {size}'d0)")
    if not terms or len(terms) > 64:
        return None
    at = " || ".join(f"{part} == {width}'h{v:x}" for v in values)
    return Property(rule.id + WORDS, rule.clause, task.top, f"!({task.in_reset()}) && ({at})",
                    " && ".join(terms))


def _declassified(rule: Rule, design: Design, public: list[list[Cycle]],
                  hits: list[tuple[int, int]]) -> tuple[NoFlow, str] | None:
    """A stated no-flow rule that the public tests break, narrowed to the reads they don't.

    A clause like "keys never appear on the read bus" is often written without saying that
    ciphertext, which depends on the key by design, is also read there. The public tests
    show which read addresses legitimately carry results: those are set aside and every
    other read is still checked. The rule keeps its clause, so a later break is a break of
    the stated text (a key turning up at an address the spec never lets it reach).
    """
    if not isinstance(rule, NoFlow) or rule.id.endswith(NARROWED) or not hits:
        return None
    selectors = [n for n in design.inputs
                 if "addr" in n.lower() and n not in rule.secret and design.inputs[n] > 1]
    if len(selectors) != 1:
        return None
    selector = selectors[0]
    seen: set[int] = set()
    for index, hit in hits:
        seen.add(public[index][hit].get(selector, 0))
    if len(seen) > DECLASSIFY:
        return None
    # Compare only the address bits that the rule itself decodes (say bus_addr[9:2]):
    # reads at other byte offsets of a result register are the same read.
    high, low = design.inputs[selector] - 1, 0
    decoded = re.search(rf"\b{selector}\s*\[(\d+):(\d+)\]", rule.secret_when)
    if decoded:
        high, low = int(decoded[1]), int(decoded[2])
    mask = (1 << (high - low + 1)) - 1
    seen = {v >> low & mask for v in seen}
    part = f"{selector}[{high}:{low}]" if decoded else selector
    aside = " && ".join(f"{part} != {high - low + 1}'h{v:x}" for v in sorted(seen))
    observe = tuple((name, f"({condition}) && {aside}") for name, condition in rule.observe)
    shown = ", ".join(f"{part}=0x{v:x}" for v in sorted(seen))
    return replace(rule, id=rule.id + NARROWED, observe=observe), shown


def _urgency(guess: tuple[Property, int]) -> int:
    """Relations to a reference cipher or between cores first; plain holds last."""
    name = guess[0].id
    if not name.startswith("step_"):
        return 1
    return 2 if any(f"_{kind}_" in name for kind in ("keep", "hold", "count")) else 0
