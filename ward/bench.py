"""python -m ward.bench: run the Ward on every practice design and score it.

The Ward gets only the task folder. The answers are read here, after it has finished.
"""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from ward.loop import Settings, Ward
from ward.model import from_environment
from ward.task import load

Lines = set[tuple[str, int]]


def _lines(where: dict[str, list[int]]) -> Lines:
    return {(file, n) for file, numbers in where.items() for n in numbers}


def grade(answer: dict[str, list[int]] | None, report: dict[str, Any]) -> dict[str, Any]:
    truth = _lines(answer or {})
    found: Lines = set().union(*map(_lines, report["locations"]))
    # What the Ward would have noticed with no security rules at all.
    noticed: Lines = set().union(*(_lines(u["lines"]) for u in report["unusual_behavior"]))
    hit = len(truth & found)
    strength = report.get("strength")
    seen = strength["visible"] if strength else 0
    caught = f"{seen - strength['visible_missed']}/{seen}" if strength else None
    return {
        "right": (report["verdict"] == "quarantine") == bool(answer) and report["evidence_replays"],
        "verdict": report["verdict"],
        "recall": round(hit / len(truth), 2) if truth else None,
        "precision": round(hit / len(found), 2) if found else None,
        "noticed_without_rules": bool(truth & noticed) if truth else bool(noticed),
        "faults_caught": caught,
        "wall_s": report["cost"]["wall_s"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ward.bench")
    parser.add_argument("designs", nargs="*", help="for example spn/clean; default is all")
    parser.add_argument("--practice", type=Path, default=Path("practice"))
    parser.add_argument("--out", type=Path, default=Path("bench_out"))
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--log", action="store_true", help="show progress")
    args = parser.parse_args(argv)
    names = args.designs or sorted(
        str(p.parent.relative_to(args.practice)) for p in args.practice.glob("*/*/task.json"))

    def work(name: str) -> dict[str, Any]:
        settings = Settings(seconds=1800, workers=4)
        log = (lambda line: print(name, line, file=sys.stderr, flush=True)) if args.log else (
            lambda line: None)
        outcome = Ward(load(args.practice / name), settings, from_environment(), log).run()
        folder = args.out / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "package.json").write_text(json.dumps(outcome.package, indent=1) + "\n")
        (folder / "report.json").write_text(json.dumps(outcome.report, indent=1) + "\n")
        return outcome.report

    right = 0
    with ThreadPoolExecutor(args.jobs) as pool:
        for name, report in zip(names, pool.map(work, names), strict=True):
            answers = json.loads((args.practice / "answers.json").read_text())
            row = grade(answers.get(name), report)
            right += row["right"]
            print(f"{name:24}", json.dumps(row), flush=True)
    print(f"{right} of {len(names)} right")
    return 0 if right == len(names) else 1


if __name__ == "__main__":
    sys.exit(main())
