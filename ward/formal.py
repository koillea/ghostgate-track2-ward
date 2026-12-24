"""Prove properties with SymbiYosys."""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ward.design import Design
from ward.props import Property, attach
from ward.sim import Cycle
from ward.task import Task
from ward.tools import run

# proven: holds forever. bounded: holds up to the depth, and nothing more is known.
PROVEN, BOUNDED, FAILED, UNKNOWN = "proven", "bounded", "failed", "unknown"


@dataclass(frozen=True)
class Answer:
    outcome: str
    log: str
    cycles: list[Cycle] | None = None  # inputs that break the property, when it failed


def read_witness(path: Path, inputs: set[str]) -> list[Cycle]:
    """Input values per cycle from a Yosys witness file."""
    raw = json.loads(path.read_text())
    cycles = []
    for step in raw["steps"]:
        bits = step["bits"][::-1]  # the text is most significant bit first
        cycle: Cycle = {}
        position = 0
        for signal in raw["signals"]:
            width = signal["width"]
            chunk = bits[position : position + width]
            position += width
            name = signal["path"][-1].removeprefix("\\")
            if len(signal["path"]) == 1 and name in inputs:
                value = sum(1 << i for i, bit in enumerate(chunk) if bit == "1")
                cycle[name] = cycle.get(name, 0) | value << signal["offset"]
        cycles.append(cycle)
    return cycles


def _sby(task: Task, props: list[Property], mode: str, depth: int, timeout: int,
         inputs: set[str], assume: str | None = None) -> Answer:
    with tempfile.TemporaryDirectory(prefix="ward-sby-") as tmp:
        cwd = Path(tmp).resolve()
        files = attach(task, props, cwd, assume)
        defines = " ".join(f"-DWARD_{p.id}" for p in props)
        defines += " -DWARD_COVER" if mode == "cover" else ""
        names = " ".join(f.name for f in files)
        # In prove mode the two engines race: one is good at shallow failures, the other
        # at finding the invariants that a full proof needs.
        engines = "smtbmc yices\n" + ("abc pdr\n" if mode == "prove" else "")
        (cwd / "job.sby").write_text(
            f"[options]\nmode {mode}\ndepth {depth}\ntimeout {timeout}\n"
            f"[engines]\n{engines}"
            f"[script]\nread_verilog -sv -formal {defines} {names}\nprep -top {task.top}\n"
            "[files]\n" + "\n".join(f.name for f in files) + "\n"
        )
        result = run(["sby", "-f", "job.sby"], cwd, timeout + 60)
        found = re.search(r"DONE \((\w+)", result.out)
        status = found[1] if found else "ERROR"
        cycles = None
        if status == "FAIL":
            # Not trace_induct.yw: that one starts from a state the design may never reach.
            for trace in sorted(cwd.glob("job/engine_*/trace.yw")):
                try:
                    cycles = read_witness(trace, inputs)
                    break
                except ValueError:
                    continue  # the losing engine was stopped while writing its trace
        return Answer(status, result.out, cycles)


def check(task: Task, design: Design, prop: Property, mode: str, depth: int,
          timeout: int = 300) -> Answer:
    """`mode` is "prove" or "bmc"."""
    return check_all(task, design, [prop], mode, depth, timeout)


def check_all(task: Task, design: Design, props: list[Property], mode: str, depth: int,
              timeout: int = 300, assume: str | None = None) -> Answer:
    """All of `props` at once. `assume` must hold on the inputs in every cycle."""
    if mode not in ("prove", "bmc"):
        raise ValueError(f"unknown mode: {mode}")
    answer = _sby(task, props, mode, depth, timeout, set(design.inputs) - {task.clock}, assume)
    passed = PROVEN if mode == "prove" else BOUNDED
    outcome = {"PASS": passed, "FAIL": FAILED}.get(answer.outcome, UNKNOWN)
    return Answer(outcome, answer.log, answer.cycles)


def reachable(task: Task, prop: Property, depth: int, timeout: int = 300) -> bool:
    """Whether the property's `when` can ever hold; if not, it proves nothing."""
    return _sby(task, [prop], "cover", depth, timeout, set()).outcome == "PASS"
