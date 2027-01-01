"""The Ward's proven properties as a SymbiYosys job anyone can rerun (proof logs included).

`assertions.sv` (ward/sva.py) holds concurrent SVA and `bind`, which open-source Yosys
does not read. This writes what it does read: a copy of the design with each property as
an immediate assertion inside its own module (the form the Ward proves internally), an
assumption that the run starts in reset, and `ward.sby`. Each property sits behind its own
`WARD_<id>` define, so one job can prove them together and another can prove one alone.

The job is run here too, one property at a time, so the folder ships with the log of each
passing proof; ward.sby keeps only the properties that passed.
"""

from __future__ import annotations

import json
import re
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from ward.props import Property, PropertyError, attach
from ward.rules import rule_from_json
from ward.task import Task
from ward.tools import ToolError, run

PER_PROPERTY_S = 180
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


def _job(task: Task, names: list[str], props: list[Property], depth: int,
         seconds: int) -> str:
    """One SymbiYosys task per property: `sby -f ward.sby` proves them all, and
    `sby -f ward.sby <id>` proves one."""
    files = " ".join(names)
    return ("[tasks]\n" + "\n".join(p.id for p in props) + "\n"
            f"[options]\nmode prove\ndepth {depth}\ntimeout {seconds}\n"
            f"[engines]\n{ENGINES}"
            "[script]\n"
            + "".join(f"{p.id}: read_verilog -sv -formal -DWARD_{p.id} {files}\n" for p in props)
            + f"hierarchy -check -top {task.top}\nproc\nflatten\n"
            # Without outputs, logic the assertions do not read is dead and goes.
            f"delete -output o:*\nopt_clean -purge\nprep -top {task.top}\n"
            # "dest source": keep the rtl/ folder inside the job's copy of the files.
            "[files]\n" + "\n".join(f"{n} {n}" if "/" in n else n for n in names) + "\n")


def write_formal(task: Task, package: dict[str, Any], dest: Path, seconds: int = 300,
                 depth: int = 24, report: dict[str, Any] | None = None,
                 workers: int = 4) -> dict[str, Any]:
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
    # Each property alone, in its own folder (SymbiYosys keeps a status database per
    # folder): its cone is small, and one slow proof does not hold up the rest.
    each = max(30, min(seconds, PER_PROPERTY_S))

    def prove(prop: Property) -> str:
        work = folder / "runs" / prop.id
        work.mkdir(parents=True)
        for f in files:
            shutil.copy(f, work / f.name)
        (work / "ward.sby").write_text(_job(task, [f.name for f in files], [prop], depth, each))
        try:
            result = run(["sby", "-f", "ward.sby", prop.id], work, each + 120)
        except ToolError as exc:
            return f"not run ({str(exc)[-120:]})"
        (work / "sby.log").write_text(result.out)
        done = re.search(r"DONE \((\w+)", result.out)
        outcome = done[1] if done else "ERROR"
        log = f"runs/{prop.id}/sby.log"
        return f"proven ({log})" if outcome == "PASS" else f"{outcome.lower()} ({log})"

    with ThreadPoolExecutor(max(1, workers)) as pool:
        for prop, outcome in zip(props, pool.map(prove, props), strict=True):
            status["properties"][prop.id]["sby"] = outcome
    # Leave the passing job as ward.sby, so rerunning it reproduces the logged proof.
    passing = [p for p in props if str(status["properties"][p.id]["sby"]).startswith("proven")]
    if passing:
        (folder / "ward.sby").write_text(_job(task, names, passing, depth, each))
    status["proven"] = len(passing)
    (folder / "status.json").write_text(json.dumps(status, indent=1) + "\n")
    return status
