"""python -m ward intake TASK  |  python -m ward replay TASK PACKAGE"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ward.evidence import replay_file
from ward.intake import intake
from ward.task import TaskError, load
from ward.tools import ToolError, cost


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ward")
    commands = parser.add_subparsers(dest="command", required=True)
    look = commands.add_parser("intake", help="inspect a task and check that its tests can fail")
    look.add_argument("task", type=Path)
    look.add_argument("--mutants", type=int, default=50)
    again = commands.add_parser("replay", help="rerun every claim in an evidence package")
    again.add_argument("task", type=Path)
    again.add_argument("package", type=Path)
    args = parser.parse_args(argv)
    try:
        task = load(args.task)
        if args.command == "intake":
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
            result = replay_file(task, args.package)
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
