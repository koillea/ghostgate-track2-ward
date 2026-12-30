"""The safety net: one clock and one token allowance for the whole run.

A Ward that runs past its time, or keeps asking a model, scores nothing, so every part
of the run answers to one budget:

- One deadline for the run. Searching stops early enough to leave a reserve for packing
  and replaying the evidence, and the reserve is used only for that.
- Every external tool's timeout is cut to what is left, so no single solver call can
  carry the run past its deadline.
- A token and call allowance for the model; once spent, the model is not asked again,
  and the same question is never asked twice.
- A watchdog: if the run is still going at the hard deadline, it stops every tool and
  exits, leaving the last verdict that was written to disk.
"""

from __future__ import annotations

import contextlib
import os
import signal
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

# The reserve for packing and replaying evidence: a share of the run, within limits.
RESERVE_SHARE = 0.12
RESERVE_LEAST = 60.0
RESERVE_MOST = 900.0
# The watchdog waits this long past the deadline before it stops everything.
GRACE = 30.0


class OutOfTime(RuntimeError):
    """The part of the run this belongs to has no time left."""


@dataclass
class Budget:
    seconds: float
    tokens: int = 200_000
    calls: int = 40
    started: float = field(default_factory=time.monotonic)
    finishing: bool = False  # packing evidence: the reserve may be spent
    events: list[str] = field(default_factory=list)  # what was cut short, for the report

    @property
    def reserve(self) -> float:
        wanted = min(RESERVE_MOST, max(RESERVE_LEAST, self.seconds * RESERVE_SHARE))
        return min(wanted, self.seconds / 2)

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def left(self) -> float:
        """Seconds left for the current phase: searching may not touch the reserve."""
        end = self.seconds if self.finishing else self.seconds - self.reserve
        return max(0.0, end - self.elapsed())

    def clip(self, seconds: float) -> float:
        """A timeout cut to what is left. Raises when nothing is left."""
        left = self.left()
        if left < 1:
            raise OutOfTime("the run's time is spent")
        return min(seconds, left)

    def cut(self, what: str) -> None:
        if what not in self.events:
            self.events.append(what)


@dataclass
class Spend:
    """Tokens and calls a model may use."""

    budget: Budget
    tokens: int = 0
    calls: int = 0
    seen: dict[int, str] = field(default_factory=dict)  # question -> answer

    def allow(self, estimate: int) -> bool:
        if self.calls >= self.budget.calls or self.tokens + estimate > self.budget.tokens:
            self.budget.cut("model: token or call allowance spent")
            return False
        return self.budget.left() > 60


_current: Budget | None = None


def current() -> Budget | None:
    return _current


def install(budget: Budget | None) -> None:
    """Make `budget` the one that tool timeouts answer to. There is one per process: run
    several Wards at once in separate processes, as the benches do."""
    global _current
    _current = budget


def clip(seconds: float) -> float:
    """A tool timeout cut to the run's budget, if one is installed."""
    return _current.clip(seconds) if _current else seconds


def check() -> None:
    """For long loops inside the Ward itself: stop when the phase has no time left."""
    if _current and _current.left() < 1:
        raise OutOfTime("the run's time is spent")


# Process groups of tools now running, so that the watchdog can stop them.
_running: set[int] = set()
_lock = threading.Lock()


def started_tool(pid: int) -> None:
    with _lock:
        _running.add(pid)


def ended_tool(pid: int) -> None:
    with _lock:
        _running.discard(pid)


def stop_tools() -> None:
    with _lock:
        groups = list(_running)
    for pid in groups:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pid, signal.SIGKILL)


def watchdog(budget: Budget, on_expiry: Callable[[], None],
             grace: float = GRACE) -> threading.Timer:
    """Past the hard deadline, stop every tool, call `on_expiry`, and leave."""
    def expire() -> None:
        stop_tools()
        try:
            on_expiry()
        finally:
            os._exit(3)

    timer = threading.Timer(max(0.0, budget.seconds - budget.elapsed()) + grace, expire)
    timer.daemon = True
    timer.start()
    return timer
