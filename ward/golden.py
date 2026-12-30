"""Equivalence with a reference model, when the task ships one.

A golden model turns "behave like the spec" into a stated, checkable policy: for the same
inputs, the design must give the same outputs as the reference. The Ward then checks the
design inside a wrapper that holds both. A run where an output differs is a violation
like any other, and it replays the same way. Without a golden model nothing changes.
"""

from __future__ import annotations

import re
import tempfile
from dataclasses import replace
from pathlib import Path

from ward.design import inspect
from ward.props import MODULE, blank_comments
from ward.task import Clause, Task

TOP = "ward_with_golden"
PREFIX = "ward_golden_"
CLAUSE = "GOLDEN"


def _renamed(text: str, names: set[str]) -> str:
    """The reference's modules under other names, so both can live in one design."""
    for name in names:
        text = re.sub(rf"\bmodule(\s+){name}\b", rf"module\1{PREFIX}{name}", text)
        # An instance: the module's name, then parameters or the instance's name.
        text = re.sub(rf"(^\s*){name}(\s*#|\s+[A-Za-z_\\])", rf"\1{PREFIX}{name}\2", text,
                      flags=re.M)
    return text


def with_golden(task: Task) -> Task:
    """The task with the reference beside the design, or the task itself if it has none."""
    if not task.golden or task.top == TOP:
        return task
    design = inspect(task)
    dest = Path(tempfile.mkdtemp(prefix="ward-golden-"))
    sources = [task.root / name for name in task.golden]
    names = {m[1] for s in sources for m in MODULE.finditer(blank_comments(s.read_text()))}
    copies = []
    for index, source in enumerate(sources):
        copy = dest / f"{index:03d}_{source.name}"
        copy.write_text(_renamed(source.read_text(), names))
        copies.append(copy)
    ports = [f"input wire [{w - 1}:0] {n}" for n, w in design.inputs.items()]
    ports += [f"output wire [{w - 1}:0] {n}" for n, w in design.outputs.items()]
    inner = [f"  wire [{w - 1}:0] {n}_ward_ref;" for n, w in design.outputs.items()]
    both = [f".{n}({n})" for n in (*design.inputs, *design.outputs)]
    ref = [f".{n}({n})" for n in design.inputs]
    ref += [f".{n}({n}_ward_ref)" for n in design.outputs]
    same = " && ".join(f"{n} == {n}_ward_ref" for n in design.outputs) or "1'b1"
    awake = f"!({task.in_reset()})"
    text = "\n".join([
        f"module {TOP} (\n  " + ",\n  ".join(ports) + "\n);",
        *inner,
        f"  {task.top} dut ({', '.join(both)});",
        f"  {PREFIX}{task.golden_top or task.top} ward_ref ({', '.join(ref)});",
        "  reg ward_awake = 1'b0;",
        f"  always @(posedge {task.clock}) ward_awake <= {awake};",
        f"  wire ward_same = {same};",
        "endmodule", ""])
    (dest / "ward_with_golden.v").write_text(text)
    rule = {"kind": "property", "id": "matches_golden", "module": TOP,
            "when": f"ward_awake && {awake}", "expect": "ward_same"}
    clause = Clause(CLAUSE, "The design behaves like the reference model shipped with the task.",
                    (), (rule,))
    files = (*task.rtl_paths(), *copies, dest / "ward_with_golden.v")
    return replace(task.with_rtl(TOP, files), clauses=(*task.clauses, clause))
