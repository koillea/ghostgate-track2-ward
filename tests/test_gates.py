"""The gate-level engine, checked against Verilator and on designs with known answers."""

import json
import random
from pathlib import Path

import pytest

from ward.decide import prove, settle
from ward.design import Design, inspect
from ward.flow import compile_rules, flow_model, property_model
from ward.formal import FAILED, PROVEN, check
from ward.gates import Graph, Latch, Model
from ward.hunt import hunt, vary
from ward.localize import causes, locate
from ward.props import Property
from ward.rules import NoFlow
from ward.sim import Cycle, Simulator
from ward.task import Task, load

DESIGN = """module inner(input clk, input rst_n, input [7:0] a, output reg [7:0] q);
  reg [7:0] mem [0:1023];
  always @(posedge clk or negedge rst_n) if (!rst_n) q <= 8'h5a; else q <= q + a;
endmodule
module top(input clk, input rst_n, input load, input [7:0] secret, input [7:0] a,
           output [7:0] out, output [7:0] sum, output flag);
  reg [7:0] held;
  reg [5:0] deep;
  wire      odd = deep == 6'd40 && a == 8'hc3;
  inner i(.clk(clk), .rst_n(rst_n), .a(a), .q(sum));
  always @(posedge clk or negedge rst_n)
    if (!rst_n) begin held <= 0; deep <= 0; end
    else begin
      if (load) held <= secret;
      deep <= (deep == 6'd41) ? 6'd41 : deep + 1;
    end
  assign flag = LEAK & held[0];
  assign out = sum ^ 8'h01;
endmodule
"""
RULE = NoFlow("private", "C1", ("secret",), "load", (("flag", "1"), ("out", "1"), ("sum", "1")))


def make(tmp_path: Path, leak: str) -> tuple[Task, Design]:
    (tmp_path / "top.v").write_text(DESIGN.replace("LEAK", leak))
    (tmp_path / "threat.json").write_text(json.dumps(
        {"clauses": [{"id": "C1", "text": "held stays private", "assets": ["held"]}]}))
    (tmp_path / "test.json").write_text(json.dumps(
        {"cycles": [{"in": {"rst_n": 0}}, {"in": {"rst_n": 1}, "expect": {"sum": 0x5A}}]}))
    (tmp_path / "task.json").write_text(json.dumps(
        {"top": "top", "rtl": ["top.v"], "clock": "clk", "reset": "rst_n", "reset_active": 0,
         "tests": ["test.json"], "threat_model": "threat.json"}))
    task = load(tmp_path)
    return task, inspect(task)


def noise(length: int, seed: int) -> list[Cycle]:
    rng = random.Random(seed)
    return [{"rst_n": 0}] + [
        {"rst_n": int(rng.random() < 0.98), "load": rng.getrandbits(1),
         "secret": rng.getrandbits(8), "a": rng.getrandbits(8)} for _ in range(length)]


def test_gates_agree_with_verilator(tmp_path: Path) -> None:
    task, design = make(tmp_path, "odd")
    net = compile_rules(task, design, [], tmp_path / "work", probe=True)
    runs = [noise(80, seed) for seed in range(5)]
    with Simulator(task, design) as sim:
        for name in design.outputs:
            bits = net.outputs[f"ward_out_{name}"]
            _, seen = net.play(runs, bits)
            for lane, cycles in enumerate(runs):
                got = [sum((int(w) >> lane & 1) << k for k, w in enumerate(row)) for row in seen]
                # Before the first clock edge the registers hold anything.
                assert got[1:] == [row[name] for row in sim.run(cycles).outputs[1:]]


def test_a_secret_that_stays_inside_is_proven_private(tmp_path: Path) -> None:
    task, design = make(tmp_path, "1'b0")
    net = compile_rules(task, design, [RULE], tmp_path / "work")
    assert flow_model(net, RULE, []).bad == 0


def test_a_deep_leak_is_found_and_located(tmp_path: Path) -> None:
    """The way out opens 40 cycles after reset, for one value of another input."""
    task, design = make(tmp_path, "odd")
    net = compile_rules(task, design, [RULE], tmp_path / "work")
    runs = [noise(60, seed) for seed in range(3)]
    for run in runs:
        for row in run[1:]:
            row["rst_n"] = 1
            row["a"] &= 0x7F  # ordinary use never sends the value that opens it
    answer = settle(flow_model(net, RULE, runs), runs, lambda cycles: True, 20)
    assert answer.outcome == FAILED and answer.cycles
    whole = compile_rules(task, design, [RULE], tmp_path / "whole", probe=True)
    lines = locate(whole, causes(whole, RULE, answer.cycles, runs))
    source = (tmp_path / "top.v").read_text().split("\n")
    assert any("wire      odd" in source[n - 1] for n in lines["top.v"])


def test_both_provers_agree(tmp_path: Path) -> None:
    task, design = make(tmp_path, "odd")
    holds = Property("steps", "C1", "top", "rst_n && $past(rst_n)", "deep >= $past(deep)")
    breaks = Property("short", "C1", "top", "rst_n", "deep < 6'd9")
    net = compile_rules(task, design, [holds, breaks], tmp_path / "work")
    assert prove(property_model(net, [holds]), 20)[0]
    assert check(task, design, holds, "prove", 10).outcome == PROVEN
    proven, cycles = prove(property_model(net, [breaks]), 20)
    assert not proven and cycles
    with Simulator(task, design, [breaks]) as sim:
        assert sim.run([{**cycles[0], "rst_n": 0}, *cycles[1:]]).violations


@pytest.mark.parametrize("seed", range(4))
def test_random_logic_proofs_match_simulation(seed: int) -> None:
    """A small random machine: whatever happens in simulation must be found by the solver."""
    rng = random.Random(seed)
    graph = Graph()
    leaves = [graph.leaf() for _ in range(6)]
    pool = list(leaves)
    for _ in range(60):
        a, b = rng.choice(pool) ^ rng.getrandbits(1), rng.choice(pool) ^ rng.getrandbits(1)
        pool.append(rng.choice((graph.both, graph.differ))(a, b))
    latches = [Latch(x >> 1, rng.choice(pool[10:]), rng.getrandbits(1), f"r{k}[0]")
               for k, x in enumerate(leaves)]
    model = Model(graph, [], latches, rng.choice(pool[20:]) ^ rng.getrandbits(1)).reduced()
    _, bad = model.simulate([[{}] * 100])  # 6 registers repeat within 64 cycles
    proven, cycles = model.ask("pdr -T 10", 10)
    assert proven == (not bad.any())
    assert proven or cycles is not None


def test_hunt_looks_ahead_from_real_states(tmp_path: Path) -> None:
    task, design = make(tmp_path, "odd")
    late = Property("late", "C1", "top", "1", "!odd")
    net = compile_rules(task, design, [late], tmp_path / "work")
    runs = [[{**row, "rst_n": int(t > 0), "a": 1} for t, row in enumerate(noise(60, 1))]]
    cycles = hunt(property_model(net, [late]), runs, 20)
    assert cycles and len(cycles) == 42
    with Simulator(task, design, [late]) as sim:
        assert sim.run(cycles).violations == {"late": [41]}


def test_vary_keeps_the_run_and_picks_the_data(tmp_path: Path) -> None:
    task, design = make(tmp_path, "odd")
    late = Property("late", "C1", "top", "1", "!odd")
    net = compile_rules(task, design, [late], tmp_path / "work")
    runs = [[{**row, "rst_n": int(t > 0), "a": 1} for t, row in enumerate(noise(60, 1))]]
    cycles = vary(property_model(net, [late]).reduced(), runs, 20)
    assert cycles and len(cycles) == 42 and cycles[41]["a"] == 0xC3
    assert all(cycles[t].get("load") == runs[0][t].get("load") for t in range(42))
    with Simulator(task, design, [late]) as sim:
        assert sim.run(cycles).violations == {"late": [41]}
