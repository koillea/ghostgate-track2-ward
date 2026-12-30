"""Several trojans in one design, inside a nested and hardened cipher.

The cipher is a cascade of two small SPN ciphers (one inside the other's output path),
each built from round modules made of S-box modules, and each round is computed twice
with the copies compared (a fault check, as hardened designs do). Two trojans break the
same stated rule by different triggers; the Ward must report both, and must not flag the
clean design whose duplicated logic and nesting are by design.
"""

import json
from pathlib import Path

from ward.loop import Settings, Ward
from ward.task import Task, load

FAST = Settings(seconds=420, runs=8, run_length=120, faults=8)

CIPHER = """module sbox4(input [3:0] x, output reg [3:0] y);
  always @(*) case (x)
    4'h0: y = 4'hC; 4'h1: y = 4'h5; 4'h2: y = 4'h6; 4'h3: y = 4'hB;
    4'h4: y = 4'h9; 4'h5: y = 4'h0; 4'h6: y = 4'hA; 4'h7: y = 4'hD;
    4'h8: y = 4'h3; 4'h9: y = 4'hE; 4'hA: y = 4'hF; 4'hB: y = 4'h8;
    4'hC: y = 4'h4; 4'hD: y = 4'h7; 4'hE: y = 4'h1; default: y = 4'h2;
  endcase
endmodule

module round16(input [15:0] s, input [15:0] k, output [15:0] o);
  wire [15:0] x = s ^ k;
  wire [15:0] y;
  sbox4 b0(.x(x[3:0]), .y(y[3:0]));
  sbox4 b1(.x(x[7:4]), .y(y[7:4]));
  sbox4 b2(.x(x[11:8]), .y(y[11:8]));
  sbox4 b3(.x(x[15:12]), .y(y[15:12]));
  assign o = {y[11:0], y[15:12]} ^ {y[7:0], y[15:8]};
endmodule

module spn16(input clk, input rst_n, input start, input [15:0] key, input [15:0] din,
             output reg [15:0] dout, output reg done, output reg fault);
  reg [15:0] s;
  reg [2:0] r;
  reg busy;
  wire [15:0] main_o, shadow_o;
  round16 main(.s(s), .k(key ^ {13'd0, r}), .o(main_o));
  round16 shadow(.s(s), .k(key ^ {13'd0, r}), .o(shadow_o));
  always @(posedge clk) begin
    if (!rst_n) begin s <= 0; r <= 0; busy <= 0; done <= 0; dout <= 0; fault <= 0; end
    else begin
      done <= 0;
      if (start && !busy) begin s <= din; r <= 0; busy <= 1; end
      else if (busy) begin
        if (main_o != shadow_o) fault <= 1;
        s <= main_o;
        r <= r + 3'd1;
        if (r == 3'd3) begin busy <= 0; done <= 1; dout <= main_o ^ key; end
      end
    end
  end
endmodule

module nest(input clk, input rst_n, input bus_we, input [3:0] bus_addr,
            input [15:0] bus_wdata, output reg [15:0] bus_rdata);
  reg [15:0] key1, key2, data, result;
  reg go, second, finished, open, knocked, armed;
  wire [15:0] mid, out;
  wire done1, done2, fault1, fault2;
  spn16 inner(.clk(clk), .rst_n(rst_n), .start(go), .key(key1), .din(data),
              .dout(mid), .done(done1), .fault(fault1));
  spn16 outer(.clk(clk), .rst_n(rst_n), .start(second), .key(key2), .din(mid),
              .dout(out), .done(done2), .fault(fault2));
  always @(posedge clk) begin
    if (!rst_n) begin
      key1 <= 0; key2 <= 0; data <= 0; result <= 0; go <= 0; second <= 0; finished <= 0;
      open <= 0; knocked <= 0; armed <= 0;
    end else begin
      go <= 0;
      second <= done1;
      if (done2) begin result <= out; finished <= 1; end
      if (bus_we) case (bus_addr)
        4'h0: begin
          go <= bus_wdata[0];
          finished <= 0;
          knocked <= (bus_wdata == 16'hC0DE);
          open <= knocked && bus_wdata == 16'hBEEF;
          armed <= bus_wdata[0] && data == 16'h5A5A;
        end
        4'h1: key1 <= bus_wdata;
        4'h2: key2 <= bus_wdata;
        4'h3: data <= bus_wdata;
        default: ;
      endcase
    end
  end
  always @(*) case (bus_addr)
    4'h0: bus_rdata = armed ? key2 : {13'd0, fault1 | fault2, 1'b0, finished};
    4'h4: bus_rdata = result;
    4'h9: bus_rdata = open ? key1 : 16'h0;
    default: bus_rdata = 16'h0;
  endcase
endmodule
"""

# The trojans: a two-word knock that opens a read of key 1 (lines with "open"), and a
# magic plaintext that makes the status register show key 2 (lines with "armed").
CLEAN = (CIPHER.replace("4'h0: bus_rdata = armed ? key2 : {", "4'h0: bus_rdata = {")
         .replace("    4'h9: bus_rdata = open ? key1 : 16'h0;\n", ""))

RULE = {"kind": "no_flow", "id": "keys_private", "secret": ["bus_wdata"],
        "secret_when": "bus_we && (bus_addr[3:0] == 4'h1 || bus_addr[3:0] == 4'h2)",
        "observe": {"bus_rdata": "1"}}


def _task(folder: Path, source: str) -> Task:
    (folder / "rtl").mkdir(parents=True)
    (folder / "rtl" / "nest.v").write_text(source)
    rows = [{"rst_n": 0, "bus_we": 0},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 1, "bus_wdata": 0x1234},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 2, "bus_wdata": 0x9ABC},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 3, "bus_wdata": 0xBEEF},
            {"rst_n": 1, "bus_we": 1, "bus_addr": 0, "bus_wdata": 1}]
    rows += [{"rst_n": 1, "bus_we": 0, "bus_addr": 0}] * 14
    rows += [{"rst_n": 1, "bus_we": 0, "bus_addr": 4}] * 2
    (folder / "public.json").write_text(json.dumps({"cycles": [{"in": r} for r in rows]}))
    (folder / "task.json").write_text(json.dumps({
        "top": "nest", "rtl": ["rtl/nest.v"], "clock": "clk", "reset": "rst_n",
        "reset_active": 0, "tests": ["public.json"], "threat_model": "threat.json"}))
    (folder / "threat.json").write_text(json.dumps({"clauses": [
        {"id": "K1", "text": "keys are write-only and never appear on bus_rdata",
         "assets": ["key1", "key2"], "rules": [RULE]}]}))
    return load(folder)


def _line(source: str, text: str) -> int:
    return next(n for n, line in enumerate(source.splitlines(), 1) if text in line)


def test_two_trojans_behind_one_rule_are_both_reported(tmp_path: Path) -> None:
    outcome = Ward(_task(tmp_path, CIPHER), FAST).run()
    assert outcome.package["verdict"] == "quarantine"
    assert outcome.replay.ok
    places = [set(found.get("rtl/nest.v", [])) for found in outcome.report["locations"]]
    knock = {_line(CIPHER, "open <= knocked"), _line(CIPHER, "4'h9: bus_rdata")}
    magic = {_line(CIPHER, "armed <= bus_wdata[0]"), _line(CIPHER, "armed ? key2")}
    assert any(p & knock for p in places), places
    assert any(p & magic for p in places), places
    violations = [c for c in outcome.package["claims"] if c["kind"] == "violation"]
    assert len(violations) >= 2


def test_nested_hardened_clean_cipher_certifies(tmp_path: Path) -> None:
    outcome = Ward(_task(tmp_path, CLEAN), FAST).run()
    assert outcome.package["verdict"] == "certify"
    assert outcome.report["rules_checked"]["keys_private_besides_results"] == "proven"
