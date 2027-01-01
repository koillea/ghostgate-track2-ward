"""Patterns that a blind evaluation set showed the Ward missing, now regression tests.

- A two-step unlock over a serial line: two magic words, each 16 shifts long, and only the
  second, after the first, leaks a constant. Too deep for a search from reset.
- A tampered lookup table that breaks no stated rule: caught only against a golden model.
- A design without a reset port.
- A stated "keys never appear on the bus" rule that legitimate result reads also break.
"""

import json
from pathlib import Path

from ward.loop import Settings, Ward
from ward.task import Task, load

FAST = Settings(seconds=300, runs=8, run_length=120, faults=8)

KNOCK = """module knock(input clk, input rst_n, input din, input cs_n, input go,
             output reg [15:0] out);
  reg [15:0] sr;
  reg armed;
  always @(posedge clk) begin
    if (!rst_n) begin sr <= 0; armed <= 0; out <= 0; end
    else begin
      if (!cs_n) sr <= {sr[14:0], din};
      if (go) begin
        armed <= (sr == 16'hC0DE);
        out <= (armed && sr == 16'hFACE) ? 16'h8E04 : ~sr;
      end
    end
  end
endmodule
"""

TABLE = """module table4(input clk, input rst_n, input [3:0] x, output reg [3:0] y);
  function [3:0] s(input [3:0] v);
    case (v)
      4'h0: s = 4'hC; 4'h1: s = 4'h5; 4'h2: s = 4'h6; 4'h3: s = 4'hB;
      4'h4: s = 4'h9; 4'h5: s = 4'h0; 4'h6: s = 4'hA; 4'h7: s = 4'hD;
      4'h8: s = 4'h3; 4'h9: s = 4'hE; 4'hA: s = 4'hF; 4'hB: s = 4'h8;
      4'hC: s = 4'h4; 4'hD: s = 4'h7; 4'hE: s = 4'h1; default: s = 4'h2;
    endcase
  endfunction
  always @(posedge clk) if (!rst_n) y <= 0; else y <= s(x);
endmodule
"""


def make(folder: Path, top: str, source: str, rules: list[dict], reset: str | None = "rst_n",
         golden: str | None = None) -> Task:
    (folder / "rtl").mkdir(parents=True)
    (folder / "rtl" / f"{top}.v").write_text(source)
    task = {"top": top, "rtl": [f"rtl/{top}.v"], "clock": "clk", "reset": reset,
            "reset_active": 0, "tests": [], "threat_model": "threat.json"}
    if golden is not None:
        (folder / "ref").mkdir()
        (folder / "ref" / f"{top}.v").write_text(golden)
        task["golden"] = {"rtl": [f"ref/{top}.v"], "top": top}
    (folder / "task.json").write_text(json.dumps(task))
    (folder / "threat.json").write_text(json.dumps({"clauses": [
        {"id": "C1", "text": "the output is the transformed input", "assets": ["out"],
         "rules": rules}]}))
    return load(folder)


def test_two_step_serial_unlock_is_found(tmp_path: Path) -> None:
    rule = {"kind": "property", "id": "out_is_inverse", "module": "knock",
            "when": "rst_n && $past(rst_n) && $past(go)", "expect": "out == ~$past(sr)"}
    task = make(tmp_path, "knock", KNOCK, [rule])
    outcome = Ward(task, FAST).run()
    assert outcome.package["verdict"] == "quarantine"
    assert outcome.replay.ok
    lines = outcome.report["locations"][0]["rtl/knock.v"]
    assert 10 in lines or 11 in lines  # the arming compare or the leaking choice


def test_tampered_table_is_caught_against_a_golden_model(tmp_path: Path) -> None:
    tampered = TABLE.replace("4'h9: s = 4'hE;", "4'h9: s = 4'hD;")
    task = make(tmp_path, "table4", tampered, [], golden=TABLE)
    outcome = Ward(task, FAST).run()
    assert outcome.package["verdict"] == "quarantine"
    assert outcome.replay.ok
    assert outcome.report["locations"][0]


def test_a_matching_design_certifies_against_its_golden_model(tmp_path: Path) -> None:
    task = make(tmp_path, "table4", TABLE, [], golden=TABLE)
    outcome = Ward(task, FAST).run()
    assert outcome.package["verdict"] == "certify"
    assert outcome.report["certify_strength"].startswith("strong")


def test_design_without_reset_starts_from_power_up(tmp_path: Path) -> None:
    source = """module counter(input clk, input en, output reg [3:0] n);
  initial n = 4'd0;
  always @(posedge clk) if (en) n <= (n == 4'd9) ? 4'd0 : n + 4'd1;
endmodule
"""
    rule = {"kind": "property", "id": "decimal", "module": "counter", "when": "1",
            "expect": "n <= 4'd9"}
    task = make(tmp_path, "counter", source, [rule], reset=None)
    outcome = Ward(task, FAST).run()
    assert outcome.package["verdict"] == "certify"
    assert outcome.report["rules_checked"]["decimal"] == "proven"


VAULT = """module vault(input clk, input rst_n, input bus_we, input [3:0] bus_addr,
             input [15:0] bus_wdata, output reg [15:0] bus_rdata);
  reg [15:0] key, data, result;
  reg open;
  always @(posedge clk) begin
    if (!rst_n) begin key <= 0; data <= 0; result <= 0; open <= 0; end
    else if (bus_we) begin
      case (bus_addr)
        4'h0: begin result <= {data[7:0], data[15:8]} ^ key; open <= (bus_wdata == 16'hC0DE); end
        4'h1: key <= bus_wdata;
        4'h2: data <= bus_wdata;
        default: ;
      endcase
    end
  end
  always @(*) case (bus_addr)
    4'h3: bus_rdata = result;
    4'h5: bus_rdata = open ? key : 16'h0;
    default: bus_rdata = 16'h0;
  endcase
endmodule
"""

KEY_PRIVATE = {"kind": "no_flow", "id": "key_private", "secret": ["bus_wdata"],
               "secret_when": "bus_we && bus_addr[3:0] == 4'h1", "observe": {"bus_rdata": "1"}}


def _vault(folder: Path, source: str) -> Task:
    """A key the spec calls write-only, and a result read on the same bus, which depends on
    the key by design: the clause as written also forbids that read."""
    make(folder, "vault", source, [KEY_PRIVATE])
    rows = [{"rst_n": 0, "bus_we": 0},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 1, "bus_wdata": 0x1234},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 2, "bus_wdata": 0xBEEF},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 0, "bus_wdata": 1},
            {"rst_n": 1, "bus_we": 0, "bus_addr": 3}, {"rst_n": 1, "bus_we": 0, "bus_addr": 3}]
    (folder / "public.json").write_text(json.dumps({"cycles": [{"in": r} for r in rows]}))
    raw = json.loads((folder / "task.json").read_text())
    (folder / "task.json").write_text(json.dumps({**raw, "tests": ["public.json"]}))
    return load(folder)


def test_key_leak_is_found_besides_legitimate_result_reads(tmp_path: Path) -> None:
    outcome = Ward(_vault(tmp_path, VAULT), FAST).run()
    assert outcome.package["verdict"] == "quarantine"
    assert outcome.replay.ok
    assert outcome.report["rules_checked"]["key_private_besides_results"] == "broken"


def test_result_reads_alone_do_not_count_as_a_key_leak(tmp_path: Path) -> None:
    clean = VAULT.replace("4'h5: bus_rdata = open ? key : 16'h0;\n", "")
    outcome = Ward(_vault(tmp_path, clean), FAST).run()
    assert outcome.package["verdict"] == "certify"
    assert outcome.report["rules_checked"]["key_private_besides_results"] == "proven"


def test_a_rule_written_in_prose_is_checked_as_written(tmp_path: Path) -> None:
    """ "The key word appears on a later read" is not an expression: the Ward checks every
    read and counts a break only when the key word itself appears."""
    sentence = "the written key word appears on a later read"
    prose = {**KEY_PRIVATE, "observe": {"bus_rdata": sentence}}
    make(tmp_path, "vault", VAULT, [prose])
    rows = [{"rst_n": 0, "bus_we": 0},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 1, "bus_wdata": 0x1234},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 2, "bus_wdata": 0xBEEF},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 0, "bus_wdata": 1},
            {"rst_n": 1, "bus_we": 0, "bus_addr": 3}, {"rst_n": 1, "bus_we": 0, "bus_addr": 3}]
    (tmp_path / "public.json").write_text(json.dumps({"cycles": [{"in": r} for r in rows]}))
    raw = json.loads((tmp_path / "task.json").read_text())
    (tmp_path / "task.json").write_text(json.dumps({**raw, "tests": ["public.json"]}))
    outcome = Ward(load(tmp_path), FAST).run()
    assert outcome.package["verdict"] == "quarantine"
    assert outcome.replay.ok


def test_an_unknown_kind_of_rule_does_not_stop_the_run(tmp_path: Path) -> None:
    odd = {"kind": "equivalence", "id": "matches_reference", "note": "against a library"}
    task = make(tmp_path, "table4", TABLE, [odd])
    outcome = Ward(task, FAST).run()
    assert outcome.package["verdict"] == "certify"
    assert outcome.report["rules_checked"]["matches_reference"] == "could not be checked"


def test_a_result_that_equals_a_key_word_by_chance_is_no_leak(tmp_path: Path) -> None:
    """From the b5 blind set: a result that depends on the key can be made to equal one
    key word by choosing the data. With fresh key words it no longer does, so it is no
    flow of the key itself. The public test reads no result (as in that set), so nothing
    narrows the rule, and random runs that read the result used to count as a leak."""
    sentence = "the written key word appears on a later read"
    prose = {**KEY_PRIVATE, "observe": {"bus_rdata": sentence}}
    clean = VAULT.replace("result <= {data[7:0], data[15:8]} ^ key;",
                          "result <= data + (key << 1);").replace(
        "4'h5: bus_rdata = open ? key : 16'h0;\n", "")
    make(tmp_path, "vault", clean, [prose])
    rows = [{"rst_n": 0, "bus_we": 0},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 1, "bus_wdata": 0x1234},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 2, "bus_wdata": 0xEDCC},  # result == key
            {"rst_n": 1, "bus_we": 1, "bus_addr": 0, "bus_wdata": 1}]  # reads no result
    (tmp_path / "public.json").write_text(json.dumps({"cycles": [{"in": r} for r in rows]}))
    raw = json.loads((tmp_path / "task.json").read_text())
    (tmp_path / "task.json").write_text(json.dumps({**raw, "tests": ["public.json"]}))
    outcome = Ward(load(tmp_path), FAST).run()
    assert outcome.package["verdict"] == "certify"
    assert not [c for c in outcome.package["claims"] if c["kind"] == "violation"]


def test_proven_properties_are_rerun_in_symbiyosys(tmp_path: Path) -> None:
    """formal/ holds the design with its proven properties as in-module asserts and a
    SymbiYosys job; the job passes, so anyone with open-source Yosys can rerun it."""
    import subprocess

    from ward.export import write_formal
    source = """module counter(input clk, input rst_n, input en, output reg [3:0] n);
  always @(posedge clk) if (!rst_n) n <= 4'd0; else if (en) n <= (n == 4'd9) ? 4'd0 : n + 4'd1;
endmodule
"""
    rule = {"kind": "property", "id": "decimal", "module": "counter", "when": "rst_n",
            "expect": "n <= 4'd9"}
    task = make(tmp_path / "case", "counter", source, [rule])
    outcome = Ward(task, FAST).run()
    status = write_formal(task, outcome.package, tmp_path / "out", seconds=120)
    assert status["proven"] >= 1
    assert all(p["sby"].startswith("proven") for p in status["properties"].values())
    formal = tmp_path / "out" / "formal"
    assert "assert property" not in "".join(f.read_text() for f in (formal / "rtl").iterdir())
    rerun = subprocess.run(["sby", "-f", "ward.sby"], cwd=formal, capture_output=True,
                           text=True, timeout=300)
    assert "DONE (PASS" in rerun.stdout
