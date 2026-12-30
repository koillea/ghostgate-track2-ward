"""The safety net: no part of a run may outlast its budget or keep asking the model."""

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import PRACTICE

from ward import budget
from ward.budget import Budget, OutOfTime, Spend
from ward.design import inspect
from ward.loop import Settings, Ward
from ward.model import suggest_rules
from ward.task import load
from ward.tools import ToolError, run

LEAK = PRACTICE.parent / "spn" / "trojan_leak"


def test_searching_leaves_a_reserve_for_the_evidence() -> None:
    plan = Budget(600)
    assert 60 <= plan.reserve <= 300
    assert plan.left() == pytest.approx(600 - plan.reserve, abs=1)
    plan.finishing = True
    assert plan.left() == pytest.approx(600, abs=1)
    assert Budget(20).reserve == 10  # never more than half the run


def test_spent_budget_stops_tools_before_they_start(tmp_path: Path) -> None:
    budget.install(Budget(0.5, started=time.monotonic() - 10))
    try:
        with pytest.raises(ToolError, match="time is spent"):
            run(["sleep", "30"], tmp_path.resolve())
        with pytest.raises(OutOfTime):
            budget.check()
    finally:
        budget.install(None)


def test_tool_timeouts_are_cut_to_what_is_left(tmp_path: Path) -> None:
    budget.install(Budget(6))  # 3 s reserve, so about 3 s to search
    try:
        began = time.monotonic()
        result = run(["sleep", "30"], tmp_path.resolve(), timeout=300)
        assert result.timed_out
        assert time.monotonic() - began < 6
    finally:
        budget.install(None)


class Counting:
    def __init__(self) -> None:
        self.tokens, self.asked = 0, 0

    def ask(self, system: str, prompt: str) -> str:
        self.asked += 1
        self.tokens += 1000
        return "[]"


def test_the_model_is_not_asked_past_its_allowance() -> None:
    task = load(LEAK)
    design = inspect(task)
    model = Counting()
    spend = Spend(Budget(3600, tokens=10_000_000, calls=1))
    suggest_rules(model, task, design, [], [], spend)
    suggest_rules(model, task, design, [], ["spn.v:12"], spend)  # a new question
    assert model.asked == 1 and spend.calls == 1
    assert "model: token or call allowance spent" in spend.budget.events


def test_the_same_question_is_never_asked_twice() -> None:
    task = load(LEAK)
    design = inspect(task)
    model = Counting()
    spend = Spend(Budget(3600))
    suggest_rules(model, task, design, [], [], spend)
    first = model.asked
    suggest_rules(model, task, design, [], [], spend)
    assert model.asked == first


def test_a_short_run_still_ends_on_time_with_an_answer(tmp_path: Path) -> None:
    written: list[str] = []
    ward = Ward(load(LEAK), Settings(seconds=45, runs=8, run_length=150, faults=8),
                checkpoint=lambda pack, report: written.append(pack["verdict"]))
    began = time.monotonic()
    outcome = ward.run()
    assert time.monotonic() - began < 45 + 30
    assert outcome.package["verdict"] in ("certify", "quarantine")
    assert outcome.replay.ok
    assert written  # an answer was on disk before the end


def test_the_watchdog_leaves_the_last_answer_and_exits(tmp_path: Path) -> None:
    """A run that hangs is stopped at its deadline; the answer written so far stands."""
    answer = tmp_path / "package.json"
    script = f"""
import json, time
from ward.budget import Budget, watchdog
plan = Budget(1)
open({str(answer)!r}, "w").write(json.dumps({{"verdict": "certify"}}))
watchdog(plan, lambda: print("expired", flush=True), grace=0.5)
time.sleep(60)
"""
    began = time.monotonic()
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                          timeout=30, check=False)
    assert time.monotonic() - began < 10
    assert done.returncode == 3 and "expired" in done.stdout
    assert json.loads(answer.read_text())["verdict"] == "certify"
