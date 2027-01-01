"""The Ward's proven properties as a SymbiYosys job anyone can rerun (proof logs included).

`assertions.sv` (ward/sva.py) holds concurrent SVA and `bind`, which open-source Yosys
does not read. This writes what it does read: a copy of the design with each property as
an immediate assertion inside its own module (the form the Ward proves internally), an
assumption that the run starts in reset, and `ward.sby`. Each property sits behind its own
`WARD_<id>` define, so one job can prove them together and another can prove one alone.

The job is run here too: first all properties at once, and if that fails, without the
ones the log names, so the folder ships with the log of a passing proof.
"""

from __future__ import annotations

import json
import re
import shutil
import time
from pathlib import Path
from typing import Any

from ward.props import Property, PropertyError, attach
from ward.rules import rule_from_json
from ward.task import Task
from ward.tools import ToolError, run

ROUNDS = 4  # proofs tried, each without the assertions the previous one broke
ENGINES = "abc pdr\nsmtbmc yices\n"  # pdr finds the invariants; smtbmc finds shallow fails


def proven_properties(package: dict[str, Any]) -> list[tuple[Property, str]]:
    """The single-copy properties the package holds proofs of, with their status."""
    found: list[tuple[Property, str]] = []
    for claim in package.get("claims", []):
        raw = claim.get("rule", {})
        if claim.get("kind") != "proof" or raw.get("kind") != "property":
            continue
        try:
            rule = rule_from_json(raw)
        except PropertyError:
            continue
        if isinstance(rule, Property):
            status = claim.get("outcome", "")
            if status == "proven" or status == "bounded":
                found.append((rule, status if status == "proven" else
                              f"bounded to {claim.get('depth', 0)} cycles"))
    return found


def _job(task: Task, names: list[str], props: list[Property], depth: int, seconds: int,
         mode: str) -> str:
    defines = " ".join(f"-DWARD_{p.id}" for p in props)
    return (f"[options]\nmode {mode}\ndepth {depth}\ntimeout {seconds}\n"
            f"[engines]\n{ENGINES if mode == 'prove' else 'smtbmc yices'}\n"
            f"[script]\nread_verilog -sv -formal {defines} {' '.join(names)}\n"
            f"hierarchy -check -top {task.top}\nproc\nflatten\n"
            # Without outputs, logic the assertions do not read is dead and goes.
            f"delete -output o:*\nopt_clean -purge\nprep -top {task.top}\n"
            # "dest source": keep the rtl/ folder inside the job's copy of the files.
            "[files]\n" + "\n".join(f"{n} {n}" if "/" in n else n for n in names) + "\n")


def _failed(log: str, ids: set[str]) -> set[str]:
    """Assertion ids a failed SymbiYosys run names."""
    named = set(re.findall(r"failed assertion \S*?(\w+) at", log))
    return {i for i in ids if any(n.endswith(i) for n in named)}


def write_formal(task: Task, package: dict[str, Any], dest: Path, seconds: int = 300,
                 depth: int = 24, report: dict[str, Any] | None = None) -> dict[str, Any]:
    """Write `dest`/formal and prove it; returns the status written to status.json.

    With the run's report, each property also says how many planted faults it caught
    (ward/strength.py): a proven property that catches none proves little."""
    folder = dest / "formal"
    shutil.rmtree(folder, ignore_errors=True)
    (folder / "rtl").mkdir(parents=True)
    found = proven_properties(package)
    status: dict[str, Any] = {"tool": "SymbiYosys (open-source Yosys)", "job": "ward.sby",
                              "properties": {}}
    if not found:
        status["note"] = "no single-copy property was proven"
        status["proven"] = 0
        (folder / "status.json").write_text(json.dumps(status, indent=1) + "\n")
        return status
    props = [p for p, _ in found]
    files = attach(task, props, folder / "rtl")
    names = [f"rtl/{f.name}" for f in files]
    caught = ((report or {}).get("strength") or {}).get("caught", {})
    for p, note in found:
        status["properties"][p.id] = {"clause": p.clause, "module": p.module,
                                      "when": p.when, "expect": p.expect,
                                      "ward": note, "sby": "not run",
                                      "faults_caught": caught.get(p.id)}
    if report and report.get("strength"):
        strength = report["strength"]
        status["faults"] = {"planted": strength.get("faults"),
                            "change_an_output": strength.get("visible"),
                            "caught_by_none": strength.get("visible_missed")}
    (folder / "ward.sby").write_text(_job(task, names, props, depth, seconds, "prove"))
    stop = time.monotonic() + seconds
    keep = list(props)
    for attempt in range(ROUNDS):
        left = int(stop - time.monotonic())
        if left < 10 or not keep:
            break
        work = folder / "runs" / f"try{attempt}"
        work.mkdir(parents=True)
        for f in files:
            shutil.copy(f, work / f.name)
        job = _job(task, [f.name for f in files], keep, depth, left, "prove")
        (work / "ward.sby").write_text(job)
        try:
            result = run(["sby", "-f", "ward.sby"], work, left + 60)
        except ToolError as exc:
            status["note"] = f"SymbiYosys could not run: {exc}"
            break
        (work / "sby.log").write_text(result.out)
        done = re.search(r"DONE \((\w+)", result.out)
        outcome = done[1] if done else "ERROR"
        if outcome == "PASS":
            for p in keep:
                status["properties"][p.id]["sby"] = f"proven (runs/try{attempt}/sby.log)"
            status["log"] = f"runs/try{attempt}/sby.log"
            break
        bad = _failed(result.out, {p.id for p in keep})
        if outcome != "FAIL" or not bad:
            for p in keep:
                status["properties"][p.id]["sby"] = f"{outcome.lower()} (runs/try{attempt})"
            break
        for p in keep:
            if p.id in bad:
                status["properties"][p.id]["sby"] = f"failed (runs/try{attempt}/sby.log)"
        keep = [p for p in keep if p.id not in bad]
    # Leave the passing job as ward.sby, so rerunning it reproduces the logged proof.
    passing = [p for p in props if str(status["properties"][p.id]["sby"]).startswith("proven")]
    if passing:
        (folder / "ward.sby").write_text(_job(task, names, passing, depth, seconds, "prove"))
    status["proven"] = len(passing)
    (folder / "status.json").write_text(json.dumps(status, indent=1) + "\n")
    return status
