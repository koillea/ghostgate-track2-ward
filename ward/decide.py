"""Settle one question about the gates: impossible, possible with a run to show it, or open."""

from __future__ import annotations

from collections.abc import Callable

from ward.formal import BOUNDED, FAILED, PROVEN, UNKNOWN, Answer
from ward.gates import Model
from ward.hunt import hunt, second_secret, vary
from ward.sim import Cycle

DEPTH = 20  # cycles from reset that a bounded answer covers


def prove(model: Model, seconds: float) -> tuple[bool, list[Cycle] | None]:
    return model.open_start().ask(f"pdr -T {max(1, int(seconds))}", seconds)


def settle(model: Model, runs: list[list[Cycle]], confirm: Callable[[list[Cycle]], bool],
           seconds: float, workers: int = 4) -> Answer:
    """`confirm` replays a run on the real design; only a confirmed run counts as a failure.

    The gates leave out what big memories hold, so a run found there may be impossible.
    """
    if model.bad == 0:
        return Answer(PROVEN, "no input reaches it")
    for share, search in ((0.15, True), (0.3, False)):
        proven, cycles = prove(model, seconds * share)
        if proven:
            return Answer(PROVEN, "pdr")
        if cycles and confirm(cycles):
            return Answer(FAILED, "pdr", cycles)
        if search:
            cycles = hunt(model, second_secret(model, runs), seconds * 0.25, workers)
            if cycles and confirm(cycles):
                return Answer(FAILED, "hunt", cycles)
            cycles = vary(model, second_secret(model, runs), seconds * 0.2)
            if cycles and confirm(cycles):
                return Answer(FAILED, "vary", cycles)
    if model.bounded(DEPTH, seconds * 0.1):
        return Answer(BOUNDED, "bmc")
    return Answer(UNKNOWN, "")
