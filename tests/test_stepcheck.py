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
from ward.sim import Simulator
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
    found: dict[str, list[Property]] = {}
    for prop, _ in mine(task, design, _runs()):
        if prop.id.startswith("step_"):
            found.setdefault(prop.id.rsplit("_", 2)[1], []).append(prop)
    assert {"round", "schedule", "count", "load", "final", "hold"} <= set(found)
    assert all(p.clause == "F1" for props in found.values() for p in props)
    net = compile_rules(task, design, [p for ps in found.values() for p in ps],
                        tmp_path / "gates")
    proven = {}
    for kind in ("round", "schedule", "final", "load"):
        proven[kind] = next((p for p in found[kind]
                             if prove(property_model(net, [p]), 120)[0]), None)
        assert proven[kind], kind

    # One S-box entry changed: the reference round no longer holds.
    broken = _task(tmp_path / "broken", _core().replace("4'h9: sbox = 4'hE;",
                                                         "4'h9: sbox = 4'hD;"))
    round_ = proven["round"]
    assert round_
    net = compile_rules(broken, inspect(broken), [round_], tmp_path / "gates2")
    holds, cycles = prove(property_model(net, [round_]), 120)
    assert not holds and cycles


def test_a_proof_deeper_than_the_solver_reaches_replays_with_a_run_that_shows_it(
        tmp_path: Path) -> None:
    """Replay asks the solver whether a proven property ever applies; a cipher round can sit
    further from reset than it looks. A recorded run where it applies stands in."""
    from ward.evidence import package, proof_claim, replay

    source = """module slow(input clk, input rst_n, output reg [6:0] n);
  always @(posedge clk) if (!rst_n) n <= 7'd0; else if (n != 7'd127) n <= n + 7'd1;
endmodule
"""
    (tmp_path / "rtl").mkdir()
    (tmp_path / "rtl" / "slow.v").write_text(source)
    (tmp_path / "task.json").write_text(json.dumps({
        "top": "slow", "rtl": ["rtl/slow.v"], "clock": "clk", "reset": "rst_n",
        "reset_active": 0, "tests": [], "threat_model": "threat.json"}))
    (tmp_path / "threat.json").write_text(json.dumps({"clauses": [
        {"id": "F1", "text": "n counts", "assets": ["n"]}]}))
    task = load(tmp_path)
    late = Property("late", "F1", "slow", "rst_n && $past(rst_n) && $past(n == 7'd90)",
                    "n == 7'd91")
    claim = proof_claim(late, "prove", 20, "proven")
    alone = replay(task, package(task, "certify", [claim]))
    assert "the property never applies, so it proves nothing" in alone.outcomes[0].reason
    run = [{"rst_n": 0}] * 2 + [{"rst_n": 1}] * 100
    with Simulator(task, inspect(task), [late], show=()) as sim:
        at = sim.run(run).applies["late"]
    shown = {**claim, "applies": {"stimulus": run, "cycle": at}}
    assert replay(task, package(task, "certify", [shown])).outcomes[0].ok
    wrong = {**claim, "applies": {"stimulus": run, "cycle": at + 1}}
    assert not replay(task, package(task, "certify", [wrong])).outcomes[0].ok


def _wrapped(result: str) -> str:
    # The core inside a top that masks its result: the glue between modules.
    return _core() + f"""module wrap(input clk, input rst_n, input go, input [63:0] pt,
            input [79:0] key, input [63:0] mask_in, output reg [63:0] ct, output reg ok);
  reg [63:0] mask; wire p_done; wire [63:0] p_dout;
  present_core u_p(.clk(clk), .rst_n(rst_n), .start(go), .din(pt), .key(key),
                   .done(p_done), .dout(p_dout));
  always @(posedge clk) begin
    if (!rst_n) begin mask <= 0; ct <= 0; ok <= 0; end
    else begin
      if (go) begin mask <= mask_in; ok <= 0; end
      if (p_done) begin ct <= {result}; ok <= 1; end
    end
  end
endmodule
"""


def test_glue_between_cores_is_found_and_a_changed_mask_breaks_it(tmp_path: Path) -> None:
    def task(folder: Path, result: str) -> Task:
        (folder / "rtl").mkdir(parents=True)
        (folder / "rtl" / "wrap.v").write_text(_wrapped(result))
        (folder / "task.json").write_text(json.dumps({
            "top": "wrap", "rtl": ["rtl/wrap.v"], "clock": "clk", "reset": "rst_n",
            "reset_active": 0, "tests": [], "threat_model": "threat.json"}))
        (folder / "threat.json").write_text(json.dumps({"clauses": [
            {"id": "F1", "text": "ct is PRESENT-80 of pt under key, masked", "assets": ["ct"]}]}))
        return load(folder)

    rng = random.Random(2)
    runs = []
    for _ in range(3):
        cycles = [{"rst_n": 0}] * 2
        for _ in range(5):
            cycles.append({"rst_n": 1, "go": 1, "pt": rng.getrandbits(64),
                           "key": rng.getrandbits(80), "mask_in": rng.getrandbits(64)})
            cycles += [{"rst_n": 1}] * (34 + rng.randrange(4))
        runs.append(cycles)
    clean = task(tmp_path / "clean", "p_dout ^ mask")
    design = inspect(clean)
    mixes = [p for p, _ in mine(clean, design, runs)
             if p.id.startswith("step_glue_") and "^" in p.expect and "ct ==" in p.expect]
    assert mixes
    net = compile_rules(clean, design, mixes, tmp_path / "gates")
    proven = next((p for p in mixes if prove(property_model(net, [p]), 120)[0]), None)
    assert proven

    # The glue takes the plaintext in place of the mask once a word matches: it breaks.
    changed = task(tmp_path / "changed", "p_dout ^ (pt[15:0] == 16'hBEEF ? pt : mask)")
    net = compile_rules(changed, inspect(changed), [proven], tmp_path / "gates2")
    holds, cycles = prove(property_model(net, [proven]), 120)
    assert not holds and cycles
