"""The task as the Ward sees it: a design, public tests and a threat model.

The layout is ours until the official kit arrives; only this file should need to
change then.

    task.json          {"top", "rtl": [...], "clock", "reset", "reset_active": 1 or 0,
                        "tests": [...], "threat_model"}
    threat_model.json  {"clauses": [{"id", "text", "assets": [...], "rules": [...]}]}
    tests/*.json       vectors: {"cycles": [{"in": {...}, "expect": {...}}]}
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

NO_RESET = "ward_no_reset"  # stands in for the reset of a design that has none


class TaskError(ValueError):
    """The task folder is malformed."""


@dataclass(frozen=True)
class Clause:
    id: str
    text: str
    assets: tuple[str, ...]
    rules: tuple[dict[str, Any], ...] = ()  # checkable form, when someone has written one


@dataclass(frozen=True)
class Task:
    root: Path
    top: str
    rtl: tuple[str, ...]
    clock: str
    reset: str
    reset_active: int  # level that means "in reset"
    tests: tuple[str, ...]
    clauses: tuple[Clause, ...]
    generated: tuple[Path, ...] = ()  # sources we made, used in place of `rtl`
    golden: tuple[str, ...] = ()  # sources of a reference model, if the task has one
    golden_top: str = ""

    def rtl_paths(self) -> list[Path]:
        return list(self.generated) or [inside(self.root, name) for name in self.rtl]

    @property
    def two_copies(self) -> bool:
        """Whether the top holds two designs side by side. Both must power up alike, or
        what one holds but never set would look like a difference."""
        return self.top in ("ward_pair", "ward_with_golden")

    @property
    def has_reset(self) -> bool:
        return self.reset != NO_RESET

    def in_reset(self) -> str:
        """The condition "reset is active", in Verilog."""
        if not self.has_reset:
            return "1'b0"
        return self.reset if self.reset_active else f"!{self.reset}"

    def hashes(self) -> dict[str, str]:
        """The task's own sources, and its reference model's, by content."""
        return {n: sha256(inside(self.root, n)) for n in (*self.rtl, *self.golden)}

    def with_rtl(self, top: str, files: tuple[Path, ...]) -> Task:
        """The same task, built from sources we generated."""
        return replace(self, top=top, generated=files)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inside(root: Path, name: str) -> Path:
    """Resolve `name` under `root`, refusing anything that escapes it."""
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise TaskError(f"path leaves the task folder: {name}")
    if not path.is_file():
        raise TaskError(f"missing file: {name}")
    return path


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise TaskError(f"cannot read {path.name}: {exc}") from exc


def load(folder: Path) -> Task:
    root = folder.resolve()
    raw = read_json(root / "task.json")
    try:
        model = read_json(inside(root, raw["threat_model"]))
        task = Task(
            root=root,
            top=raw["top"],
            rtl=tuple(raw["rtl"]),
            clock=raw["clock"],
            # A design without a reset port starts from its power-up values.
            reset=raw["reset"] or NO_RESET,
            reset_active=int(raw.get("reset_active", 1) if raw["reset"] else 1),
            tests=tuple(raw["tests"]),
            golden=tuple(raw.get("golden", {}).get("rtl", ())),
            golden_top=str(raw.get("golden", {}).get("top", "")),
            clauses=tuple(
                Clause(c["id"], c["text"], tuple(c["assets"]), tuple(c.get("rules", ())))
                for c in model["clauses"]
            ),
        )
    except (KeyError, TypeError) as exc:
        raise TaskError(f"task is missing a field: {exc}") from exc
    task.rtl_paths()
    for name in task.golden:
        inside(root, name)
    for test in task.tests:
        inside(root, test)
    return task
