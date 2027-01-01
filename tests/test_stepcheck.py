"""Step properties from the reference ciphers: found without help, proven, and broken by a
fault in the design's own S-box, which properties mined from the design itself describe."""

import json
import random
from pathlib import Path

from ward.decide import prove
from ward.design import inspect
from ward.flow import compile_rules, property_model
from ward.mine import mine
from ward.props import Property
from ward.task import Task, load


def _core() -> str:
    # A plain PRESENT-80 core: one round per clock, start loads, done after round 31.
    sbox = "C56B90AD3EF84712"
    cases = " ".join(f"4'h{i:X}: sbox = 4'h{v};" for i, v in enumerate(sbox))
    return f"""module present_core(input clk, input rst_n, input start, input [63:0] din,
                    input [79:0] key, output reg done, output reg [63:0] dout);
  reg [63:0] state; reg [79:0] kreg; reg [5:0] round; reg busy;
  function [3:0] sbox(input [3:0] x); case (x) {cases} endcase endfunction
  function [63:0] layer(input [63:0] s); integer i; begin
    for (i = 0; i < 16; i = i + 1) layer[i*4 +: 4] = sbox(s[i*4 +: 4]); end endfunction
  function [63:0] perm(input [63:0] s); integer i; begin perm = 0;
    for (i = 0; i < 64; i = i + 1) perm[(i == 63) ? 63 : (16*i) % 63] = s[i]; end endfunction
  function [79:0] kup(input [79:0] k, input [5:0] r); reg [79:0] t; begin
    t = {{k[18:0], k[79:19]}}; t[79:76] = sbox(t[79:76]); t[19:15] = t[19:15] ^ r[4:0];
    kup = t; end endfunction
  always @(posedge clk) begin
    if (!rst_n) begin busy <= 0; done <= 0; round <= 0; state <= 0; kreg <= 0; dout <= 0; end
    else begin
      done <= 0;
      if (start && !busy) begin state <= din; kreg <= key; round <= 1; busy <= 1; end
      else if (busy) begin
        if (round <= 31) begin
          state <= perm(layer(state ^ kreg[79:16])); kreg <= kup(kreg, round);
          round <= round + 1;
        end else begin dout <= state ^ kreg[79:16]; done <= 1; busy <= 0; end
      end
    end
  end
endmodule
"""


def _task(folder: Path, source: str) -> Task:
    (folder / "rtl").mkdir(parents=True)
    (folder / "rtl" / "present_core.v").write_text(source)
    (folder / "task.json").write_text(json.dumps({
        "top": "present_core", "rtl": ["rtl/present_core.v"], "clock": "clk",
        "reset": "rst_n", "reset_active": 0, "tests": [], "threat_model": "threat.json"}))
    (folder / "threat.json").write_text(json.dumps({"clauses": [
        {"id": "F1", "text": "dout is PRESENT-80 of din under key", "assets": ["dout"]}]}))
    return load(folder)


def _runs() -> list[list[dict[str, int]]]:
    rng = random.Random(1)
    runs = []
    for _ in range(3):
        cycles = [{"rst_n": 0}] * 2
        for _ in range(6):
            cycles.append({"rst_n": 1, "start": 1, "din": rng.getrandbits(64),
                           "key": rng.getrandbits(80)})
            cycles += [{"rst_n": 1}] * (34 + rng.randrange(4))
        runs.append(cycles)
    return runs


def test_step_properties_are_found_and_proven(tmp_path: Path) -> None:
    task = _task(tmp_path / "clean", _core())
    design = inspect(task)
    found: dict[str, Property] = {}
    for prop, _ in mine(task, design, _runs()):
        if prop.id.startswith("step_"):
            found[prop.id.rsplit("_", 2)[1]] = prop  # the last: the strongest guard
    assert {"round", "schedule", "count", "load", "final"} <= set(found)
    assert all(p.clause == "F1" for p in found.values())
    net = compile_rules(task, design, list(found.values()), tmp_path / "gates")
    for kind in ("round", "schedule", "final"):
        assert prove(property_model(net, [found[kind]]), 120)[0], kind

    # One S-box entry changed: the reference round no longer holds.
    broken = _task(tmp_path / "broken", _core().replace("4'h9: sbox = 4'hE;",
                                                         "4'h9: sbox = 4'hD;"))
    net = compile_rules(broken, inspect(broken), [found["round"]], tmp_path / "gates2")
    proven, cycles = prove(property_model(net, [found["round"]]), 120)
    assert not proven and cycles
