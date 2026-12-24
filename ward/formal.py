"""Prove properties with SymbiYosys."""

from __future__ import annotations

import re
import tempfile
from pathlib import Path

from ward.props import Property, attach
from ward.task import Task
from ward.tools import run

# proven: holds forever. bounded: holds up to the depth, and nothing more is known.
PROVEN, BOUNDED, FAILED, UNKNOWN = "proven", "bounded", "failed", "unknown"


def _sby(task: Task, prop: Property, mode: str, depth: int, timeout: int) -> tuple[str, str]:
    with tempfile.TemporaryDirectory(prefix="ward-sby-") as tmp:
        cwd = Path(tmp).resolve()
        files = attach(task, [prop], cwd)
        defines = f"-DWARD_{prop.id}" + (" -DWARD_COVER" if mode == "cover" else "")
        names = " ".join(f.name for f in files)
        (cwd / "job.sby").write_text(
            f"[options]\nmode {mode}\ndepth {depth}\ntimeout {timeout}\n"
            "[engines]\nsmtbmc yices\n"
            f"[script]\nread_verilog -sv -formal {defines} {names}\nprep -top {task.top}\n"
            "[files]\n" + "\n".join(f.name for f in files) + "\n"
        )
        result = run(["sby", "-f", "job.sby"], cwd, timeout + 60)
        status = re.search(r"DONE \((\w+)", result.out)
        return (status[1] if status else "ERROR"), result.out


def check(task: Task, prop: Property, mode: str, depth: int, timeout: int = 300) -> tuple[str, str]:
    """Returns (outcome, log). `mode` is "prove" or "bmc"."""
    if mode not in ("prove", "bmc"):
        raise ValueError(f"unknown mode: {mode}")
    status, log = _sby(task, prop, mode, depth, timeout)
    if status == "PASS":
        return (PROVEN if mode == "prove" else BOUNDED), log
    return (FAILED if status == "FAIL" else UNKNOWN), log


def reachable(task: Task, prop: Property, depth: int, timeout: int = 300) -> bool:
    """Whether the property's `when` can ever hold; if not, it proves nothing."""
    return _sby(task, prop, "cover", depth, timeout)[0] == "PASS"
