"""Run external tools with a timeout, and keep count of what they cost."""

from __future__ import annotations

import os
import resource
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from ward import budget


class ToolError(RuntimeError):
    """A tool could not run, or answered something we cannot interpret."""


@dataclass(frozen=True)
class Result:
    code: int
    out: str
    timed_out: bool = False


_STARTED = time.monotonic()


def cost() -> tuple[float, float]:
    """Wall seconds since start, and CPU seconds used by us and every finished tool."""
    usages = [resource.getrusage(who) for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)]
    return time.monotonic() - _STARTED, sum(u.ru_utime + u.ru_stime for u in usages)


def run(
    cmd: list[str], cwd: Path, timeout: float = 300, env: dict[str, str] | None = None
) -> Result:
    """Run `cmd` in `cwd`; stdout and stderr come back together.

    `cwd` must be absolute. A relative path that silently resolves to the wrong
    place is how a test ends up checking nothing.
    """
    if not cwd.is_absolute():
        raise ToolError(f"working directory must be absolute: {cwd}")
    try:
        timeout = budget.clip(timeout)  # no tool may carry the run past its deadline
    except budget.OutOfTime as exc:
        raise ToolError(f"{cmd[0]}: {exc}") from exc
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env={**os.environ, **(env or {})},
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        raise ToolError(f"{cmd[0]} is not installed or not on PATH") from exc
    timed_out = False
    budget.started_tool(proc.pid)
    try:
        raw, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        # Solvers run as grandchildren, so stop the whole group.
        os.killpg(proc.pid, signal.SIGKILL)
        raw, _ = proc.communicate()
        timed_out = True
    finally:
        budget.ended_tool(proc.pid)
    return Result(proc.returncode, raw.decode(errors="replace"), timed_out)
