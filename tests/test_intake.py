import json
import shutil
from pathlib import Path

import pytest

from ward.intake import intake
from ward.task import Task, TaskError, load


def test_practice_tasks_are_usable(any_task: Task) -> None:
    found = intake(any_task)
    assert found.problems == []
    assert found.checks == 16
    assert 0 < found.caught < found.mutants


def test_registers_are_found_with_their_resets(trojaned: Task) -> None:
    registers = {r.name: r for r in intake(trojaned, mutants=4).design.registers}
    assert set(registers) == {"lock", "key_set", "key", "scratch", "rdata", "hist"}
    assert registers["scratch"].width == 32
    assert all(r.has_reset for r in registers.values())


@pytest.fixture
def copy(clean: Task, tmp_path: Path) -> Path:
    return Path(shutil.copytree(clean.root, tmp_path / "task"))


def test_missing_reset_is_reported(copy: Path) -> None:
    rtl = copy / "rtl/regvault.v"
    rtl.write_text(rtl.read_text().replace("            scratch <= 32'h0;\n", "", 1))
    registers = {r.name: r for r in intake(load(copy), mutants=4).design.registers}
    assert not registers["scratch"].has_reset
    assert registers["lock"].has_reset


def test_tests_that_check_nothing_are_a_problem(copy: Path) -> None:
    for path in (copy / "tests").iterdir():
        raw = json.loads(path.read_text())
        path.write_text(json.dumps({"cycles": [{"in": c["in"]} for c in raw["cycles"]]}))
    assert "the public tests check no output values" in intake(load(copy), mutants=4).problems


def test_tests_that_cannot_fail_are_a_problem(copy: Path) -> None:
    # They check values, but only during reset, where every copy behaves the same.
    row = {"in": {"rst": 1}, "expect": {}}
    (copy / "tests/lock.json").write_text(json.dumps({"cycles": [row] * 2}))
    (copy / "tests/scratch.json").write_text(
        json.dumps({"cycles": [row, {"in": {"rst": 1}, "expect": {"locked_o": 0}}]}))
    found = intake(load(copy), mutants=3)
    assert found.caught == 0
    assert "the public tests pass on every broken copy of the design" in found.problems


def test_unknown_expected_values_are_refused(copy: Path) -> None:
    (copy / "tests/lock.json").write_text(
        json.dumps({"cycles": [{"in": {}, "expect": {"rdata": "x"}}]}))
    with pytest.raises(TaskError, match="not a number"):
        intake(load(copy))


def test_failing_public_tests_are_a_problem(copy: Path) -> None:
    rtl = copy / "rtl/regvault.v"
    rtl.write_text(rtl.read_text().replace("lock | wdata[0]", "lock"))
    assert "the public tests fail on the delivered design" in intake(load(copy)).problems


def test_unknown_asset_is_a_problem(copy: Path) -> None:
    model = copy / "threat_model.json"
    model.write_text(model.read_text().replace('"lock"', '"lokc"'))
    assert any("lokc" in p for p in intake(load(copy), mutants=4).problems)


def test_paths_cannot_leave_the_task(copy: Path) -> None:
    task = copy / "task.json"
    task.write_text(task.read_text().replace("rtl/regvault.v", "../../etc/passwd"))
    with pytest.raises(TaskError, match="leaves the task folder"):
        load(copy)
