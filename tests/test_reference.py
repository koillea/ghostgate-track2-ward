"""Checking results against the standard ciphers a spec names (ward/ciphers.py, reference.py).

Regression tests for the nested-cipher blind set, where every miss broke only the stated
"matches the reference" rule and no golden model shipped:
- a trigger value written into a field (plaintext, IV, master key) changes the result;
- a trigger that counts runs changes every Nth result of back-to-back runs.

And for the cmp blind set (pass 2):
- a trigger on a relation between input words (no single constant matches it) is found
  with the values the solver chose to wake its compare;
- a one-shot bomb many runs in, behind a periodic fault, is found as a second cause.
"""

import json
from pathlib import Path

from ward.ciphers import lea128, present80, speck64_128, trivium
from ward.design import inspect
from ward.loop import Settings, Ward
from ward.reference import (
    assignments,
    calibrate,
    equivalence_rules,
    read_spec,
    search,
)
from ward.sim import Simulator
from ward.task import Task, load

FAST = Settings(seconds=300, runs=8, run_length=120, faults=8)


def test_ciphers_match_their_official_vectors() -> None:
    assert present80(0, 0) == 0x5579C1387B228445
    assert present80(0, (1 << 80) - 1) == 0xE72C46C0F5945049
    assert speck64_128(0x3B7265747475432D, 0x1B1A1918131211100B0A090803020100) == \
        0x8C6FA548454E028B
    key = int.from_bytes(bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0"), "little")
    block = int.from_bytes(bytes(range(0x10, 0x20)), "little")
    assert lea128(block, key).to_bytes(16, "little").hex() == "9fc84e3528c6c6185532c7a704648bfd"
    stream = trivium(int.from_bytes(bytes([0x80] + [0] * 9), "little"), 0, 64, 3)
    assert stream.to_bytes(8, "little").hex() == "38eb86ff730d7a9c"


def test_formulas_are_read_from_spec_prose() -> None:
    text = """
    kP1 = LEA_enc(master, 1)[79:0]   kS1 = LEA_enc(master, 2)
    kP = LEA-128_enc(master, CONST_P)[79:0]        (PRESENT key)
    ct = Speck64/128_enc( PRESENT-80_enc(pt, kP), kS )  XOR  Trivium_keystream(kT, iv)[63:0]
    `CONST_P = 1`, write bit0=start
    """
    found = assignments(text)
    assert found["kP1"] == ("slice", ("call", "lea", [("var", "master"), ("num", 1)]), 79, 0)
    assert found["CONST_P"] == ("num", 1)
    assert found["ct"][0] == "xor"
    assert "bit0" not in found  # a plain name is not a formula


SPECK = """module spk(input clk, input rst_n, input bus_we, input [9:0] bus_addr,
           input [31:0] bus_wdata, output reg [31:0] bus_rdata);
  reg [63:0] pt; reg [127:0] k; reg [63:0] ct; reg busy, done; reg [4:0] r;
  reg [31:0] x, y, kk, l0, l1, l2; reg [1:0] runs; reg [5:0] total;
  wire [7:0] idx = bus_addr[9:2];
  wire [31:0] xn = ({x[7:0], x[31:8]} + y) ^ kk;
  wire [31:0] yn = {y[28:0], y[31:29]} ^ xn;
  wire [31:0] ln = (kk + {l0[7:0], l0[31:8]}) ^ {27'd0, r};
  wire [31:0] kn = {kk[28:0], kk[31:29]} ^ ln;
  always @(posedge clk or negedge rst_n)
    if (!rst_n) begin
      pt <= 0; k <= 0; ct <= 0; busy <= 0; done <= 0; r <= 0; runs <= 0; total <= 0;
      x <= 0; y <= 0; kk <= 0; l0 <= 0; l1 <= 0; l2 <= 0;
    end else begin
      if (bus_we) case (idx)
        8'h00: if (bus_wdata[0]) begin
                 busy <= 1; done <= 0; r <= 0; x <= pt[63:32]; y <= pt[31:0];
                 kk <= k[31:0]; l0 <= k[63:32]; l1 <= k[95:64]; l2 <= k[127:96];
               end
        8'h01: pt[31:0] <= bus_wdata;   8'h02: pt[63:32] <= bus_wdata;
        8'h03: k[31:0] <= bus_wdata;    8'h04: k[63:32] <= bus_wdata;
        8'h05: k[95:64] <= bus_wdata;   8'h06: k[127:96] <= bus_wdata;
        default: ;
      endcase
      if (busy) begin
        x <= xn; y <= yn; kk <= kn; l0 <= l1; l1 <= l2; l2 <= ln; r <= r + 5'd1;
        if (r == 5'd26) begin
          busy <= 0; done <= 1; runs <= runs + 2'd1; total <= total + 6'd1;
          ct <= {xn, yn} ^ TAMPER;
        end
      end
    end
  always @* case (idx)
    8'h00: bus_rdata = {30'd0, busy, done};
    8'h10: bus_rdata = ct[31:0];
    8'h11: bus_rdata = ct[63:32];
    default: bus_rdata = 32'd0;
  endcase
endmodule
"""

SPEC = """# spk

```
ct = Speck64/128_enc(pt, k)
```
{promise}
| reg         | index     | access | meaning                            |
|-------------|-----------|--------|------------------------------------|
| CTRL/STATUS | 0x00      | w/r    | write bit0=start; read {{busy,done}} |
| PT          | 0x01-0x02 | w      | 64-bit plaintext                   |
| K           | 0x03-0x06 | w      | 128-bit key                        |
| RESULT      | 0x10-0x11 | r      | 64-bit ciphertext                  |

bus_addr[9:2] = register index.
"""

TRIGGER = "((pt == 64'h0123456789ABCDEF) ? 64'h1 : 64'h0)"
EVERY_THIRD = "((runs == 2'd2) ? 64'h80 : 64'h0)"


def speck_task(folder: Path, tamper: str, promise: str = "") -> Task:
    (folder / "rtl").mkdir(parents=True)
    (folder / "rtl" / "spk.v").write_text(SPECK.replace("TAMPER", tamper))
    (folder / "spec.md").write_text(SPEC.format(promise=promise))
    (folder / "task.json").write_text(json.dumps({
        "top": "spk", "rtl": ["rtl/spk.v"], "clock": "clk", "reset": "rst_n",
        "reset_active": 0, "tests": [], "threat_model": "threat.json"}))
    (folder / "threat.json").write_text(json.dumps({"clauses": [{
        "id": "F1", "text": "The block computes ct = Speck64/128_enc(pt, k) exactly.",
        "assets": ["ct"], "rules": [{"kind": "equivalence", "id": "matches_reference",
                                     "note": "no golden model ships"}]}]}))
    return load(folder)


def test_a_trigger_value_that_changes_the_result_is_found(tmp_path: Path) -> None:
    outcome = Ward(speck_task(tmp_path, TRIGGER), FAST).run()
    assert outcome.package["verdict"] == "quarantine"
    assert outcome.replay.ok
    broken = outcome.report["reference_breaks"]
    assert len(broken) == 1 and "0x123456789abcdef" in broken[0]["trigger"]
    assert 29 in broken[0]["location"]["rtl/spk.v"]  # the compare against the trigger value


def test_a_clean_design_matches_the_reference(tmp_path: Path) -> None:
    outcome = Ward(speck_task(tmp_path, "64'h0", "Back-to-back runs give the same result."),
                   FAST).run()
    assert outcome.package["verdict"] == "certify"
    assert outcome.replay.ok
    assert outcome.report["rules_checked"]["matches_reference"].startswith("sampled")


def _search(task: Task) -> list[str]:
    design = inspect(task)
    (rule, clause), = equivalence_rules(task)
    spec = read_spec(task, design, rule, clause)
    with Simulator(task, design, show=(spec.rdata,)) as sim:
        cal = calibrate(task, spec, sim)
        found, _ = search(task, design, spec, sim, cal, lambda: True, lambda _: None)
    return [m.why for m in found]


def test_a_trigger_that_counts_runs_is_found_back_to_back(tmp_path: Path) -> None:
    task = speck_task(tmp_path, EVERY_THIRD, "Back-to-back runs give the same result.")
    assert _search(task) == ["encryption number 3 back to back without reset"]


def test_back_to_back_runs_are_not_checked_unless_the_spec_promises_them(
        tmp_path: Path) -> None:
    assert _search(speck_task(tmp_path, EVERY_THIRD)) == []


RELATION = "(((pt[31:0] + pt[63:32]) == 32'hC0FFEE11) ? 64'h100 : 64'h0)"
PERIODIC_AND_LATE = ("(((runs == 2'd2) ? 64'h80 : 64'h0) ^ "
                     "((total == 6'd29) ? 64'hF000 : 64'h0))")


def test_a_trigger_on_a_relation_between_input_words_is_found(tmp_path: Path) -> None:
    outcome = Ward(speck_task(tmp_path, RELATION), FAST).run()
    assert outcome.package["verdict"] == "quarantine"
    assert outcome.replay.ok
    broken = outcome.report["reference_breaks"]
    assert any("solver" in b["trigger"] for b in broken)


def test_a_late_bomb_behind_a_periodic_fault_is_a_second_find(tmp_path: Path) -> None:
    task = speck_task(tmp_path, PERIODIC_AND_LATE, "Back-to-back runs give the same result.")
    assert _search(task) == ["encryption number 3 back to back without reset",
                             "encryption number 30 back to back without reset"]
    design = inspect(task)
    (rule, clause), = equivalence_rules(task)
    spec = read_spec(task, design, rule, clause)
    with Simulator(task, design, show=(spec.rdata,)) as sim:
        found, _ = search(task, design, spec, sim, calibrate(task, spec, sim), lambda: True,
                          lambda _: None)
    text = (tmp_path / "rtl" / "spk.v").read_text().splitlines()
    periodic, late = ([text[n - 1] for n in m.location["rtl/spk.v"]] for m in found)
    assert periodic and all("runs" in line for line in periodic)  # the every-3rd counter
    assert late and all("total" in line for line in late)  # the bomb's counter
