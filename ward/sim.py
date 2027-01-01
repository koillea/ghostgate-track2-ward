"""Simulate a design with Verilator, one set of input values per clock cycle."""

from __future__ import annotations

import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType

from ward.design import Design
from ward.props import Property, attach
from ward.task import NO_RESET, Task
from ward.tools import ToolError, run

Cycle = dict[str, int]
PERIOD = 10


@dataclass(frozen=True)
class Trace:
    outputs: list[Cycle]
    violations: dict[str, list[int]]  # property id -> cycles where it failed
    applies: dict[str, int] = field(default_factory=dict)  # property id -> first cycle it applies


class Simulator:
    """A compiled design. Building is slow and running is fast, so build once."""

    def __init__(self, task: Task, design: Design, props: list[Property] | None = None,
                 watch: str | None = None, show: tuple[str, ...] | None = None,
                 twins: bool = False) -> None:
        """`watch` is an extra expression to print; `show` limits which outputs are printed."""
        self.task, self.design, self.twins = task, design, twins
        self._printed = {n: f"o_{n}" for n in (design.outputs if show is None else show)}
        if watch:
            self._printed["ward_probe"] = watch
        self.inputs = [n for n in design.inputs if n != task.clock]
        self._dir = Path(tempfile.mkdtemp(prefix="ward-sim-")).resolve()
        try:
            self._build(props or [])
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> Simulator:
        return self

    def __exit__(self, kind: type[BaseException] | None, exc: BaseException | None,
                 trace: TracebackType | None) -> None:
        self.close()

    def close(self) -> None:
        shutil.rmtree(self._dir, ignore_errors=True)

    def _build(self, props: list[Property]) -> None:
        files = attach(self.task, props, self._dir)
        ins, outs = self.design.inputs, self.design.outputs
        width = sum(ins[n] for n in self.inputs)
        ports = [f".{self.task.clock}(clk)"]
        ports += [f".{n}(i_{n})" for n in self.inputs] + [f".{n}(o_{n})" for n in outs]
        lines = [
            "module ward_tb;",
            "  reg clk = 0;",
            f"  reg [{width - 1}:0] vec [0:0];",
            "  integer n, c, fd, got;",
            "  string path;",
            *(f"  reg [{ins[n] - 1}:0] i_{n} = 0;" for n in self.inputs),
            *(f"  wire [{w - 1}:0] o_{n};" for n, w in outs.items()),
            f"  {self.task.top} dut ({', '.join(ports)});",
            "  initial begin",
            '    if (!$value$plusargs("vec=%s", path)) $fatal(1, "no vectors");',
            '    if (!$value$plusargs("n=%d", n)) $fatal(1, "no length");',
            '    fd = $fopen(path, "r"); if (fd == 0) $fatal(1, "cannot open vectors");',
            "    for (c = 0; c < n; c = c + 1) begin",
            '      got = $fscanf(fd, "%h", vec[0]); if (got != 1) $fatal(1, "short vectors");',
            f"      {{{', '.join(f'i_{n}' for n in self.inputs)}}} = vec[0];",
            "      #4;",
            *(f'      $display("WARD_OUT %0d {n} %h", c, {e});' for n, e in self._printed.items()),
            "      #1 clk = 1; #5 clk = 0;",
            "    end",
            '    $display("WARD_DONE %0d", c); $finish;',
            "  end",
            "endmodule",
        ]
        (self._dir / "ward_tb.sv").write_text("\n".join(lines) + "\n")
        defines = ["-DWARD_SIM", *(f"-DWARD_{p.id}" for p in props)]
        result = run(
            ["verilator", "--binary", "--timing", "-j", "4", "-Wno-fatal", "-Wno-lint",
             "-Wno-style", "--timescale", "1ns/1ns", "--x-assign", "unique", "--x-initial",
             "unique", "-CFLAGS", "-O0", *defines, "--top-module", "ward_tb",
             "ward_tb.sv", *(f.name for f in files)],
            self._dir, 900,
        )
        if result.code != 0:
            raise ToolError(f"verilator could not build the design: {result.out[-1500:]}")

    def run(self, cycles: list[Cycle], seed: int = 1) -> Trace:
        """Seeds other than 1 start unreset registers from different random values.

        Two copies of a design must start alike, so they get all zeros or all ones.
        """
        fill = (seed + 1) % 2 if self.twins else 2
        rows = []
        for index, cycle in enumerate(cycles):
            unknown = set(cycle) - set(self.inputs) - {NO_RESET}
            if unknown:
                raise ToolError(f"cycle {index} drives unknown inputs: {sorted(unknown)}")
            word = 0
            for name in self.inputs:
                value, width = cycle.get(name, 0), self.design.inputs[name]
                if not 0 <= value < 1 << width:
                    raise ToolError(f"cycle {index}: {name} does not fit in {width} bits")
                word = word << width | value
            rows.append(f"{word:x}")
        with tempfile.NamedTemporaryFile("w", suffix=".hex", dir=self._dir) as handle:
            handle.write("\n".join(rows) + "\n")
            handle.flush()
            result = run(
                [str(self._dir / "obj_dir" / "Vward_tb"), f"+vec={handle.name}",
                 f"+n={len(cycles)}", f"+verilator+rand+reset+{fill}", f"+verilator+seed+{seed}"],
                self._dir, 300,
            )
        if f"WARD_DONE {len(cycles)}\n" not in result.out:
            raise ToolError(f"simulation did not finish: {result.out[-500:]}")
        outputs: list[Cycle] = [{} for _ in cycles]
        for cycle_no, name, value in re.findall(r"^WARD_OUT (\d+) (\w+) (\w+)$", result.out, re.M):
            outputs[int(cycle_no)][name] = int(value, 16)
        violations: dict[str, list[int]] = {}
        for prop, time in re.findall(r"^WARD_VIOLATION (\w+) (\d+)$", result.out, re.M):
            violations.setdefault(prop, []).append(int(time) // PERIOD)
        applies = {prop: int(time) // PERIOD for prop, time in
                   re.findall(r"^WARD_APPLIES (\w+) (\d+)$", result.out, re.M)}
        return Trace(outputs, violations, applies)
