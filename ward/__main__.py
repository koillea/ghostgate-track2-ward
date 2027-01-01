"""python -m ward run TASK OUT  |  intake TASK  |  replay TASK PACKAGE"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from ward.budget import watchdog
from ward.design import inspect
from ward.evidence import replay_file
from ward.export import write_formal
from ward.golden import with_golden
from ward.intake import intake
from ward.loop import Settings, Ward
from ward.model import from_environment
from ward.props import PropertyError
from ward.sva import write_sva
from ward.task import TaskError, load
from ward.tools import ToolError, cost

FORMAL_S = 300  # SymbiYosys rerun of the proven properties, after the verdict is on disk


def _write(path: Path, content: dict[str, Any]) -> None:
    """Whole or not at all: a reader never sees half a file."""
    spare = path.with_suffix(".tmp")
    spare.write_text(json.dumps(content, indent=1) + "\n")
    os.replace(spare, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ward")
    commands = parser.add_subparsers(dest="command", required=True)
    full = commands.add_parser("run", help="examine a design and write a verdict with evidence")
    full.add_argument("task", type=Path)
    full.add_argument("out", type=Path, help="folder for package.json and report.json")
    # Six tasks share a four-hour round, so one task gets 40 minutes unless told otherwise.
    full.add_argument("--minutes", type=float, default=40)
    full.add_argument("--tokens", type=int, default=200_000, help="model allowance")
    full.add_argument("--workers", type=int, default=4)
    look = commands.add_parser("intake", help="inspect a task and check that its tests can fail")
    look.add_argument("task", type=Path)
    look.add_argument("--mutants", type=int, default=50)
    again = commands.add_parser("replay", help="rerun every claim in an evidence package")
    again.add_argument("task", type=Path)
    again.add_argument("package", type=Path)
    args = parser.parse_args(argv)
    try:
        task = load(args.task)
        if args.command == "run":
            args.out.mkdir(parents=True, exist_ok=True)

            def write(pack: dict[str, Any], report: dict[str, Any]) -> None:
                _write(args.out / "package.json", pack)
                _write(args.out / "report.json", report)

            settings = Settings(seconds=args.minutes * 60, workers=args.workers,
                                tokens=args.tokens)
            ward = Ward(task, settings, from_environment(), print, checkpoint=write)

            def expired() -> None:
                print("watchdog: the run passed its deadline; leaving the last answer written",
                      flush=True)

            timer = watchdog(ward.budget, expired)
            try:
                outcome = ward.run()
            finally:
                timer.cancel()
            write(outcome.package, outcome.report)
            try:
                written = write_sva(ward.task, inspect(ward.task), outcome.package, args.out)
                print(f"assertions.sv: {len(written)} assertions")
            except (ToolError, OSError, PropertyError) as exc:
                print(f"assertions.sv: not written ({exc})")
            try:
                proved = write_formal(getattr(ward, "original", ward.task), outcome.package,
                                      args.out, seconds=FORMAL_S,
                                      report=outcome.report, workers=args.workers)
                print(f"formal/: {proved.get('proven', 0)} of {len(proved['properties'])} "
                      "properties proven again in SymbiYosys")
            except (ToolError, OSError, PropertyError) as exc:
                print(f"formal/: not written ({exc})")
            print(f"verdict: {outcome.package['verdict']} {outcome.report['locations'] or ''}")
            ok = outcome.replay.ok
        elif args.command == "intake":
            found = intake(task, args.mutants)
            design = found.design
            print(f"{task.top}: {len(design.inputs)} inputs, {len(design.outputs)} outputs, "
                  f"{len(design.registers)} registers, {design.cells} cells")
            for reg in design.registers:
                if not reg.has_reset:
                    print(f"  no reset: {reg.module}.{reg.name} ({reg.source})")
            print(f"public tests: {found.checks} checks, {len(found.failures)} failures, "
                  f"caught {found.caught} of {found.mutants} broken copies")
            for problem in found.problems:
                print(f"PROBLEM: {problem}")
            ok = found.usable
        else:
            result = replay_file(with_golden(task), args.package)
            for item in result.outcomes:
                print(f"{'ok  ' if item.ok else 'FAIL'} {item.claim}: {item.reason}")
            ok = result.ok
    except (TaskError, ToolError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    wall, cpu = cost()
    print(f"cost: {wall:.1f} s, {cpu:.1f} CPU s")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
