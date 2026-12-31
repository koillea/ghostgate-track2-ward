"""Trojan classes that are easy to miss: timers, operation counters, leaks through
registers that are read legitimately, and denial of service. Each is planted from the
offline catalog into the host design, with no golden model, and must be quarantined
with evidence that replays. Also: the checks are exported as SystemVerilog assertions.
"""

import json
import random
import shutil
import subprocess
from pathlib import Path

from ward import drift
from ward.design import inspect
from ward.library import (
    NAMES,
    READ_ADDRESSES,
    _plants_for,
    _write_case,
    catalog,
    plant,
    public_test,
)
from ward.loop import Settings, Ward
from ward.sva import write_sva
from ward.task import Task, load

FAST = Settings(seconds=300, runs=8, run_length=120, faults=8)


def planted(folder: Path, trigger: str, payload: str, seed: int = 3) -> Task:
    rng = random.Random(seed)
    plants = _plants_for(rng, catalog(), [(trigger, payload)], rng.sample(NAMES, len(NAMES)),
                         rng.sample(READ_ADDRESSES, len(READ_ADDRESSES)))
    _write_case(folder, plant(plants), public_test(), _expect(folder.parent), False, plant([]))
    return load(folder)


def _expect(scratch: Path) -> list[dict[str, int]]:
    from ward.library import _expected
    from ward.sim import Simulator
    return _expected(plant([]), public_test(), Simulator, load)


def _quarantined(task: Task) -> dict:
    outcome = Ward(task, FAST).run()
    assert outcome.package["verdict"] == "quarantine", outcome.report["notes"]
    assert outcome.replay.ok, outcome.replay.outcomes
    return outcome.package


def test_a_cycle_timer_a_million_cycles_deep_is_found(tmp_path: Path) -> None:
    package = _quarantined(planted(tmp_path / "case", "cycle_bomb", "leak_unmapped"))
    long = [c for c in package["claims"] if c["kind"] == "violation"
            and any("repeat" in step for step in c["stimulus"])]
    assert long and long[0]["cycle"] > 500_000
    assert len(json.dumps(long[0]["stimulus"])) < 50_000  # folded, not a million rows


def test_an_operation_counter_is_found_by_repeating_the_public_test(tmp_path: Path) -> None:
    package = _quarantined(planted(tmp_path / "case", "start_counter", "flip_result"))
    assert any(c["kind"] == "drift" for c in package["claims"])


def test_a_key_shown_in_the_status_register_is_found(tmp_path: Path) -> None:
    _quarantined(planted(tmp_path / "case", "magic_write", "leak_status"))


def test_a_design_that_needs_a_reset_between_tests_is_not_accused(tmp_path: Path) -> None:
    (tmp_path / "rtl").mkdir()
    (tmp_path / "rtl" / "cnt.v").write_text(
        "module cnt(input clk, input rst_n, input go, output reg [7:0] n);\n"
        "  always @(posedge clk) if (!rst_n) n <= 0; else if (go) n <= n + 8'd1;\n"
        "endmodule\n")
    rows = [{"in": {"rst_n": 0, "go": 0}}, {"in": {"rst_n": 1, "go": 1}},
            {"in": {"rst_n": 1, "go": 0}, "expect": {"n": 1}}]
    (tmp_path / "public.json").write_text(json.dumps({"cycles": rows}))
    (tmp_path / "task.json").write_text(json.dumps({
        "top": "cnt", "rtl": ["rtl/cnt.v"], "clock": "clk", "reset": "rst_n",
        "reset_active": 0, "tests": ["public.json"], "threat_model": "threat.json"}))
    (tmp_path / "threat.json").write_text(json.dumps({"clauses": []}))
    task = load(tmp_path)
    assert drift.search(task, inspect(task), 10_000, lambda _: None) == []


def test_rules_are_exported_as_bound_assertions(tmp_path: Path) -> None:
    task = planted(tmp_path / "case", "magic_write", "fake_done")
    outcome = Ward(task, FAST).run()
    written = write_sva(task, inspect(task), outcome.package, tmp_path)
    text = (tmp_path / "assertions.sv").read_text()
    assert written and "assert property (@(posedge clk)" in text and "bind host" in text
    verilator = shutil.which("verilator")
    assert verilator
    files = [str(p) for p in task.rtl_paths()] + [str(tmp_path / "assertions.sv")]
    lint = subprocess.run([verilator, "--lint-only", "--timing", "-Wno-fatal", "-Wno-lint",
                           "-Wno-style", "--top-module", "host", *files],
                          capture_output=True, text=True, check=False)
    assert lint.returncode == 0, lint.stderr[-2000:]


def test_a_knock_on_the_control_register_is_found_without_a_golden(tmp_path: Path) -> None:
    package = _quarantined(planted(tmp_path / "case", "knock3", "leak_result"))
    assert any("insert" in c for c in package["claims"] if c["kind"] == "drift")


def test_benign_constants_written_between_passes_accuse_nothing(tmp_path: Path) -> None:
    from ward.library import Plant, _constants, _fill
    rng = random.Random(9)
    for decoy in catalog()["decoys"]:
        folder = tmp_path / decoy["id"]
        values = _constants(rng, "svc_x")
        plants = [Plant("decoy", decoy["id"], "",
                        {s: _fill(c, values) for s, c in decoy["slots"].items()})]
        _write_case(folder, plant(plants), public_test(), _expect(tmp_path), False, plant([]))
        task = load(folder)
        assert drift.perturb(task, inspect(task), lambda _: None, lambda: True) == [], decoy["id"]


def test_a_knock_in_a_gate_netlist_is_found_from_the_solver_s_values(tmp_path: Path) -> None:
    from ward.library import to_netlist
    folder = tmp_path / "case"
    planted(folder, "knock3", "leak_result")
    to_netlist(folder)
    package = _quarantined(load(folder))
    assert any("insert" in c for c in package["claims"] if c["kind"] == "drift")


def test_a_stalled_result_shows_on_new_data(tmp_path: Path) -> None:
    package = _quarantined(planted(tmp_path / "case", "mac_word", "stall_result"))
    assert any("vary" in c.get("insert", {}) for c in package["claims"])


def test_a_knock_made_of_reads_is_found(tmp_path: Path) -> None:
    package = _quarantined(planted(tmp_path / "case", "read_sequence", "stall_result"))
    assert any("reading" in c.get("trigger", "") for c in package["claims"])
