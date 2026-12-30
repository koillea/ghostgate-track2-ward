"""What is in the design: ports, registers, and which registers lack a reset."""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ward.task import Task
from ward.tools import ToolError, run


@dataclass(frozen=True)
class Register:
    module: str
    name: str
    width: int
    has_reset: bool  # a hint: a reset that is renamed or inverted on the way is not seen
    source: str


@dataclass(frozen=True)
class Scope:
    """A module that is used exactly once, and how a simulation reaches its signals."""

    module: str
    path: str
    widths: dict[str, int]
    registers: frozenset[str]
    inputs: frozenset[str]
    outputs: frozenset[str]


@dataclass(frozen=True)
class Design:
    inputs: dict[str, int]
    outputs: dict[str, int]
    registers: tuple[Register, ...]
    signals: frozenset[str]
    cells: int
    scopes: tuple[Scope, ...] = ()
    instant_reset: bool = False  # some registers reset without waiting for the clock
    places: tuple[tuple[str, tuple[str, ...]], ...] = ()  # module -> its instance paths

    def structure(self) -> dict[str, Any]:
        """How the design is built: how deep modules nest, which are used more than once,
        and pairs of the same module side by side, as duplicated (fault-checked) logic is.

        Repeated and duplicated logic is where a trojan hides in one copy, or where a
        trojan in the shared module is in every copy at once; neither changes a verdict.
        """
        depth = max((p.count(".") for _, paths in self.places for p in paths), default=0)
        repeated = {m: len(paths) for m, paths in self.places if len(paths) > 1}
        twins = sorted({(m, p.rpartition(".")[0]) for m, paths in self.places for p in paths
                        if sum(q.rpartition(".")[0] == p.rpartition(".")[0]
                               for q in paths) > 1})
        return {"nesting_depth": depth, "modules_used_more_than_once": repeated,
                "side_by_side_copies": [f"{m} in {parent}" for m, parent in twins]}


def yosys(script: str, cwd: Path, timeout: float = 600) -> str:
    result = run(["yosys", "-Q", "-T", "-p", script], cwd, timeout)
    if result.code != 0:
        raise ToolError(f"yosys failed: {result.out[-800:]}")
    return result.out


def read_command(files: list[Path], defines: tuple[str, ...] = ()) -> str:
    flags = " ".join(f"-D{d}" for d in defines)
    return f"read_verilog -sv {flags} " + " ".join(f'"{f}"' for f in files)


def inspect(task: Task) -> Design:
    with tempfile.TemporaryDirectory() as tmp:
        cwd = Path(tmp).resolve()
        yosys(
            f"{read_command(task.rtl_paths())}; hierarchy -check -top {task.top}; "
            "proc -norom; opt_clean; write_json design.json",
            cwd,
        )
        modules: dict[str, Any] = json.loads((cwd / "design.json").read_text())["modules"]
    top = modules[task.top]
    widths = {n: len(p["bits"]) for n, p in top["ports"].items()}
    direction = {n: p["direction"] for n, p in top["ports"].items()}
    registers: list[Register] = []
    signals: set[str] = set()
    cells = 0
    for name, module in modules.items():
        cells += len(module["cells"])
        # A register and the port it drives share bits; the later entry wins, so the
        # internal name goes last.
        names = {tuple(n["bits"]): label for label, n in sorted(
                     module["netnames"].items(), key=lambda item: item[0] not in module["ports"])
                 if not n.get("hide_name")}
        # Aliases share bits, so take the names from the list, not from `names`.
        signals.update(n for n, net in module["netnames"].items() if not net.get("hide_name"))
        # An array may have become a memory, or registers called name[0], name[1] and so on.
        signals.update({n.partition("[")[0] for n in signals})
        signals.update(str(c["parameters"]["MEMID"]).removeprefix("\\")
                       for c in module["cells"].values() if "MEMID" in c["parameters"])
        # After `proc` a synchronous reset is a mux on the register's input.
        driver = {tuple(c["connections"]["Y"]): c for c in module["cells"].values()
                  if c["type"] == "$mux"}
        reset_bits = module["ports"].get(task.reset, {}).get("bits")
        for cell in module["cells"].values():
            if "dff" not in cell["type"]:
                continue
            q = tuple(cell["connections"]["Q"])
            mux = driver.get(tuple(cell["connections"]["D"]))
            resets = cell["type"] in ("$adff", "$adffe", "$sdff", "$sdffe", "$aldff") or (
                mux is not None
                and mux["connections"]["S"] == reset_bits
                and tuple(mux["connections"]["B"]) != q  # otherwise reset only holds the value
            )
            registers.append(
                Register(name, names.get(q, "?"), len(q), resets,
                         cell["attributes"].get("src", ""))
            )
    places: dict[str, list[str]] = {}
    pending = [(task.top, "dut")]
    while pending:
        name, path = pending.pop()
        places.setdefault(name, []).append(path)
        pending += [(cell["type"], f"{path}.{label}")
                    for label, cell in modules[name]["cells"].items() if cell["type"] in modules]
    scopes = []
    for name, paths in sorted(places.items()):
        if len(paths) != 1 or not all(re.fullmatch(r"\w+", p) for p in paths[0].split(".")):
            continue
        module = modules[name]
        ports = module["ports"]
        scopes.append(Scope(
            name, paths[0],
            {n: len(net["bits"]) for n, net in module["netnames"].items()
             if not net.get("hide_name") and re.fullmatch(r"\w+", n)},
            frozenset(r.name for r in registers if r.module == name),
            frozenset(n for n, p in ports.items() if p["direction"] == "input"),
            frozenset(n for n, p in ports.items() if p["direction"] == "output"),
        ))
    return Design(
        inputs={n: w for n, w in widths.items() if direction[n] == "input"},
        outputs={n: w for n, w in widths.items() if direction[n] == "output"},
        registers=tuple(sorted(registers, key=lambda r: (r.module, r.name))),
        signals=frozenset(signals),
        cells=cells,
        scopes=tuple(scopes),
        instant_reset=any(c["type"] in ("$adff", "$adffe", "$aldff", "$aldffe")
                          for m in modules.values() for c in m["cells"].values()),
        places=tuple((m, tuple(paths)) for m, paths in sorted(places.items())),
    )
