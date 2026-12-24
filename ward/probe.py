"""An instrumented copy of the design: watch every one-bit decision, and switch any off.

A trojan's trigger is a condition that ordinary runs never meet. So we record which
one-bit signals never change while the design is exercised, and then ask, for a run
that breaks a rule, which of those the violation depends on.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ward.design import Design, inspect, read_command, yosys
from ward.task import Task

PROBE, TIE = "ward_probe", "ward_tie"
_SKIP = {"$scopeinfo", "$check", "$print", "$assert", "$assume", "$cover"}
Span = tuple[str, int, int]  # file, first line, last line
CellId = tuple[str, str]  # module, cell


@dataclass(frozen=True)
class Cell:
    type: str
    spans: tuple[Span, ...]
    inputs: frozenset[int]
    outputs: frozenset[int]


@dataclass(frozen=True)
class Probed:
    task: Task
    design: Design
    watched: tuple[CellId, ...]  # cells with a one-bit result
    paths: tuple[tuple[int, str], ...]  # each place a watched bit appears: index, signal path
    state: tuple[str, ...]  # path of every register
    cells: dict[CellId, Cell]
    leaving: frozenset[tuple[str, int]]  # bits that leave their module

    def tie(self, index: int, value: int) -> int:
        """Value of the tie input that holds watched bit `index` at `value`."""
        return 2 * index + value + 1

    def watch(self) -> str:
        """One expression holding every watched bit, for the simulator to print."""
        return "{" + ", ".join(path for _, path in reversed(self.paths)) + "}"


def _spans(source: str, files: dict[str, str]) -> tuple[Span, ...]:
    found = []
    for part in source.split("|"):
        match = re.fullmatch(r"(.*):(\d+)\.\d+-(\d+)\.\d+", part)
        if match and match[1] in files:
            found.append((files[match[1]], int(match[2]), int(match[3])))
    return tuple(found)


def _bits(raw: list[Any]) -> list[int]:
    return [b for b in raw if isinstance(b, int)]


def _instances(modules: dict[str, Any], module: str, path: str) -> Iterator[tuple[str, str]]:
    yield module, path
    for name, cell in modules[module]["cells"].items():
        if cell["type"] in modules:
            yield from _instances(modules, cell["type"], f"{path}.\\{name} ")


def instrument(task: Task, dest: Path, limit: int = 4000) -> Probed:
    dest.mkdir(parents=True, exist_ok=True)
    yosys(
        f"{read_command(task.rtl_paths())}; hierarchy -check -top {task.top}; "
        "proc -norom; opt_clean; write_json plain.json",
        dest,
    )
    netlist = json.loads((dest / "plain.json").read_text())
    modules = netlist["modules"]
    files = {str(p): n for p, n in zip(task.rtl_paths(), task.rtl, strict=True)}
    cells: dict[CellId, Cell] = {}
    watched: list[CellId] = []
    labels: dict[str, list[int]] = {name: [] for name in modules}
    registers: dict[str, list[str]] = {name: [] for name in modules}
    leaving: set[tuple[str, int]] = set()
    ties: list[str] = []
    for module, body in modules.items():
        leaving |= {(module, b) for p in body["ports"].values() if p["direction"] != "input"
                    for b in _bits(p["bits"])}
        for name, raw in body["cells"].items():
            if raw["type"] in _SKIP:
                continue
            ins: set[int] = set()
            outs: set[int] = set()
            directions = raw["port_directions"]
            for port, bits in raw["connections"].items():
                (outs if directions[port] == "output" else ins).update(_bits(bits))
            where = _spans(raw["attributes"].get("src", ""), files)
            cells[module, name] = Cell(raw["type"], where, frozenset(ins), frozenset(outs))
            if "dff" in raw["type"] or "latch" in raw["type"]:
                label = f"ward_r{len(registers[module])}"
                registers[module].append(label)
                body["netnames"][label] = {"hide_name": 0, "bits": raw["connections"]["Q"],
                                           "attributes": {"keep": "1"}}
            if len(outs) != 1 or raw["type"] in modules or len(watched) >= limit:
                continue
            port = next(p for p, d in directions.items() if d == "output")
            for value in (0, 1):
                ties.append(f"mutate -mode const{value} -module {module} -cell {name} "
                            f"-port {port} -portbit 0 -ctrl {TIE} WIDTH {len(ties) + 1}")
            index = len(watched)
            watched.append((module, name))
            labels[module].append(index)
            body["netnames"][f"ward_p{index}"] = {
                "hide_name": 0, "bits": sorted(outs), "attributes": {"keep": "1"}}
    places = list(_instances(modules, task.top, "dut"))
    paths = [(i, f"{path}.ward_p{i}") for module, path in places for i in labels[module]]
    state = [f"{path}.{label}" for module, path in places for label in registers[module]]
    (dest / "probed.json").write_text(json.dumps(netlist))
    width = str(len(ties).bit_length())
    (dest / "ties.ys").write_text("\n".join(t.replace("WIDTH", width) for t in ties) + "\n")
    yosys("read_json probed.json; script ties.ys; write_verilog -noattr -noparallelcase probed.v",
          dest)
    probed = task.with_rtl(task.top, (dest / "probed.v",))
    return Probed(probed, inspect(probed), tuple(watched), tuple(paths), tuple(state), cells,
                  frozenset(leaving))
