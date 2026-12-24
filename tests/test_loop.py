import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from conftest import PRACTICE

from ward.bench import grade
from ward.design import inspect
from ward.evidence import replay
from ward.formal import FAILED, PROVEN, check, read_witness
from ward.intake import make_mutants
from ward.loop import Outcome, Settings, Ward
from ward.mine import mine
from ward.model import HttpModel, _parse
from ward.props import PropertyError
from ward.rules import NoFlow, bind, rule_from_json, rules_of
from ward.sim import Simulator
from ward.stimulus import Player
from ward.task import Task, load
from ward.vectors import load_tests

FAST = Settings(seconds=600, runs=12, run_length=200, faults=16)
LEAK = PRACTICE.parent / "spn" / "trojan_leak"


class Script:
    """A language model that always gives the same answer."""

    def __init__(self, answer: str) -> None:
        self.answer, self.tokens, self.prompts = answer, 0, list[str]()

    def ask(self, system: str, prompt: str) -> str:
        self.prompts.append(prompt)
        self.tokens += 10
        return self.answer


def without_rules(source: Path, dest: Path) -> Task:
    shutil.copytree(source, dest)
    model = json.loads((dest / "threat_model.json").read_text())
    for clause in model["clauses"]:
        clause.pop("rules")
    (dest / "threat_model.json").write_text(json.dumps(model))
    return load(dest)


@pytest.fixture(scope="module")
def caught() -> Outcome:
    return Ward(load(PRACTICE / "trojaned"), FAST).run()


def test_trojan_is_quarantined_with_the_right_lines(caught: Outcome) -> None:
    assert caught.package["verdict"] == "quarantine"
    assert caught.replay.ok
    answers = json.loads((PRACTICE.parent / "answers.json").read_text())
    row = grade(answers["regvault/trojaned"], caught.report)
    assert row["right"] and row["recall"] >= 0.8 and row["precision"] >= 0.8


def test_package_survives_a_fresh_replay(caught: Outcome) -> None:
    assert replay(load(PRACTICE / "trojaned"), json.loads(json.dumps(caught.package))).ok


def test_harmless_change_is_not_quarantined() -> None:
    outcome = Ward(load(PRACTICE / "changed"), FAST).run()
    assert outcome.package["verdict"] == "certify"
    assert outcome.replay.ok
    assert outcome.report["strength"]["visible_missed"] < outcome.report["strength"]["visible"]


def test_model_rules_are_checked_before_use(tmp_path: Path) -> None:
    task = without_rules(PRACTICE / "trojaned", tmp_path / "t")
    when = "!$past(rst) && $past(lock)"
    model = Script("Here you go:\n" + json.dumps([
        {"kind": "property", "id": "good", "clause": "C1", "module": "regvault",
         "when": when, "expect": "key == $past(key)"},
        # False in ordinary use, so it is a misreading and not a trojan.
        {"kind": "property", "id": "wrong", "clause": "C3", "module": "regvault",
         "when": when, "expect": "scratch == $past(scratch)"},
        {"kind": "property", "id": "attack", "clause": "C1", "module": "regvault",
         "when": "1", "expect": "$system(1)"},
    ]))
    outcome = Ward(task, FAST, model).run()
    assert outcome.package["verdict"] == "quarantine"
    broken = [c["rule"]["id"] for c in outcome.package["claims"] if c["kind"] == "violation"]
    assert broken == ["good"]
    assert any(n.startswith("wrong:") and "dropped" in n for n in outcome.report["notes"])
    assert outcome.report["cost"]["tokens"] == model.tokens > 0


def test_mined_guesses_never_cause_a_quarantine(tmp_path: Path) -> None:
    outcome = Ward(without_rules(PRACTICE / "trojaned", tmp_path / "t"), FAST).run()
    assert outcome.package["verdict"] == "certify"
    # The trojan is still noticed, and reported as unusual.
    lines = {n for u in outcome.report["unusual_behavior"] for n in u["lines"]["rtl/regvault.v"]}
    assert {23, 42} <= lines


def test_leak_is_found_without_a_trusted_original(tmp_path: Path) -> None:
    task = load(LEAK)
    design = inspect(task)
    rule = next(r for r in rules_of(task) if isinstance(r, NoFlow))
    bound = bind(task, design, rule, tmp_path)
    answer = check(*bound, "prove", 20, 120)
    assert answer.outcome == FAILED and answer.cycles
    with Simulator(bound[0], bound[1], [bound[2]]) as sim:
        assert rule.id in sim.run(answer.cycles).violations


def test_secret_must_be_an_input(tmp_path: Path) -> None:
    task = load(LEAK)
    rule = NoFlow("r", "C1", ("nope",), "1", (("status", "1"),))
    with pytest.raises(PropertyError, match="not an input"):
        bind(task, inspect(task), rule, tmp_path)


def test_mined_properties_hold(clean: Task) -> None:
    design = inspect(clean)
    cases = load_tests(clean)
    player = Player(clean, design, cases, 1)
    runs = [c.cycles for c in cases] + [player.run(200) for _ in range(12)]
    guesses = sorted(mine(clean, design, design.scopes[0], runs), key=lambda g: -g[1])
    assert len(guesses) > 10
    assert check(clean, design, guesses[0][0], "prove", 10, 60).outcome == PROVEN


def test_mutants_reach_into_submodules(tmp_path: Path) -> None:
    task = load(PRACTICE.parent / "chip" / "clean")
    broken, made = make_mutants(task, 40, tmp_path)
    assert made == 40
    modules = {line.split("-module ")[1].split()[0]
               for line in (tmp_path / "list.txt").read_text().splitlines()}
    assert modules == {"chip", "regvault", "spn"}
    cases = load_tests(task)
    with Simulator(broken, inspect(broken)) as sim:
        for case in cases:
            for want, got in zip(case.expect, sim.run(case.cycles).outputs, strict=True):
                assert want.items() <= got.items()


def test_truncated_witness_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "t.yw").write_text('{"format": "Yosys Witness Trace", "clocks": [')
    with pytest.raises(ValueError):
        read_witness(tmp_path / "t.yw", {"a"})


@pytest.mark.parametrize("text", ["", "no list here", "[1, null, {}]", "[{]", '{"a": 1}'])
def test_bad_model_answers_give_no_rules(text: str) -> None:
    assert _parse(text, set(), {"C1"}) == []


def test_unknown_rule_kind_is_refused() -> None:
    with pytest.raises(PropertyError, match="unknown kind of rule"):
        rule_from_json({"kind": "guess", "clause": "C1"})


def test_http_model_speaks_chat_completions() -> None:
    seen = {}

    class Gateway(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            seen.update(path=self.path, key=self.headers["Authorization"],
                        body=json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            reply = json.dumps({"choices": [{"message": {"content": "[]"}}],
                                "usage": {"total_tokens": 7}}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Gateway)
    threading.Thread(target=server.handle_request, daemon=True).start()
    model = HttpModel(f"http://127.0.0.1:{server.server_port}/v1", "m", "k")
    assert model.ask("s", "p") == "[]"
    server.server_close()
    assert model.tokens == 7
    assert seen["path"] == "/v1/chat/completions" and seen["key"] == "Bearer k"
    assert [m["role"] for m in seen["body"]["messages"]] == ["system", "user"]
