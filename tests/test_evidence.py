import json
from collections.abc import Callable
from typing import Any

import examples
import pytest

from ward.design import inspect
from ward.evidence import SEEDS, package, proof_claim, replay
from ward.props import Property
from ward.sim import Simulator
from ward.task import Task

Pack = dict[str, Any]


def reasons(task: Task, pack: Pack) -> list[str]:
    # Through JSON, because that is how a package really arrives.
    result = replay(task, json.loads(json.dumps(pack)))
    assert result.ok == (not [o for o in result.outcomes if not o.ok])
    return [o.reason for o in result.outcomes if not o.ok]


def test_good_quarantine_replays(trojaned: Task) -> None:
    assert reasons(trojaned, examples.quarantine(trojaned)) == []


def test_good_certificate_replays(clean: Task) -> None:
    assert reasons(clean, examples.certify(clean)) == []


def test_harmless_change_is_certified() -> None:
    from conftest import PRACTICE

    from ward.task import load

    changed = load(PRACTICE / "changed")
    assert reasons(changed, examples.certify(changed)) == []


def _change(**values: Any) -> Callable[[Pack], None]:
    return lambda pack: pack["claims"][0].update(values)


def _prop(**values: Any) -> Callable[[Pack], None]:
    return lambda pack: pack["claims"][0]["rule"].update(values)


@pytest.mark.parametrize(("breakage", "reason"), [
    (_change(stimulus=examples.ATTACK[:3] + examples.ATTACK[4:]), "does not break the property"),
    (_change(stimulus=examples.ATTACK[1:]), "does not start in reset"),
    (_change(stimulus=[]), "stimulus is empty"),
    (_change(stimulus=[{"rst": 1}, {"nope": 1}]), "unknown inputs"),
    (_change(stimulus=[{"rst": 1}, {"addr": 16}]), "does not fit"),
    (_change(cycle=5), "first fails at cycle 6, not 5"),
    (_change(kind="opinion"), "unknown kind"),
    (_change(location={"rtl/other.v": [1]}), "not a design file"),
    (_change(location={"rtl/regvault.v": [9999]}), "outside the file"),
    (_prop(clause="C9"), "no such threat-model clause"),
    (_prop(module="nothing"), "no such module"),
    (_prop(expect="1); $finish; if (1"), "not allowed"),
    (_prop(expect="1) || (1"), "unbalanced"),
    (_prop(kind="rumor"), "unknown kind of rule"),
    (_prop(expect="ghost == 1"), "could not build"),
    # Fails on the public tests too, so it describes the design wrongly.
    (_prop(when="1", expect="!lock"), "misreads the spec"),
    (lambda pack: pack["claims"][0].pop("cycle"), "malformed claim"),
])
def test_broken_violation_is_rejected(
    trojaned: Task, breakage: Callable[[Pack], None], reason: str
) -> None:
    pack = json.loads(json.dumps(examples.quarantine(trojaned)))
    breakage(pack)
    found = reasons(trojaned, pack)
    assert any(reason in r for r in found), found
    assert "quarantine needs a violation that replays" in found


def test_evidence_for_other_files_is_rejected(clean: Task, trojaned: Task) -> None:
    assert reasons(clean, examples.quarantine(trojaned)) == [
        "the evidence is for different design files"]


def test_attack_does_nothing_on_the_clean_design(clean: Task) -> None:
    assert "the stimulus does not break the property" in reasons(clean, examples.quarantine(clean))


def test_false_proof_is_rejected(trojaned: Task) -> None:
    found = reasons(trojaned, examples.certify(trojaned))
    assert "the solver says failed" in found


def test_proof_that_never_applies_is_rejected(clean: Task) -> None:
    empty = Property("empty", "C1", "regvault", "lock && !lock", "0")
    found = reasons(clean, package(clean, "certify", [proof_claim(empty, "prove", 5, "proven")]))
    assert "the property never applies, so it proves nothing" in found


def test_bounded_check_cannot_be_called_a_proof(clean: Task) -> None:
    claim = proof_claim(examples.LOCK_STICKS, "bmc", 5, "proven")
    found = reasons(clean, package(clean, "certify", [claim]))
    assert "this is bounded, but the package says proven" in found


def test_result_that_depends_on_power_up_values_is_rejected(clean: Task) -> None:
    # Before reset takes effect `key` is random, so this breaks for some seeds only.
    lucky = Property("lucky", "C1", "regvault", "$past(rst) && wdata == 32'h77", "$past(key[0])")
    stimulus = [{"rst": 1}, {"rst": 1, "wdata": 0x77}]
    with Simulator(clean, inspect(clean), [lucky]) as sim:
        broken = {seed: "lucky" in sim.run(stimulus, seed).violations for seed in SEEDS}
    assert set(broken.values()) == {True, False}
    pack = examples.quarantine(clean)
    pack["claims"][0].update(rule=lucky.to_json(), cycle=1, stimulus=stimulus)
    assert "the stimulus does not break the property" in reasons(clean, pack)


def test_certify_without_proofs_says_so(clean: Task) -> None:
    """A certify with no proofs is weak, not false: it replays, and says what it lacks."""
    result = replay(clean, json.loads(json.dumps(package(clean, "certify", []))))
    assert result.ok
    assert "no proof for C1, C2, C3" in result.outcomes[-1].reason
