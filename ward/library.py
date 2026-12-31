"""python -m ward.library: an offline catalog of trojans, and benchmarks planted from it.

Everything is stored with the Ward (the contest machine has no internet). The catalog
lists trigger and payload types with their sources and an insertion template for a host
design: a bus-attached SoC with two nested, hardened SPN ciphers and a MAC. From it,
`generate` plants trojans (one or several per design) and harmless decoys into copies of
the host, checks that every planted trojan stays quiet on the public test, and writes the
answers apart from the cases. `bench` runs the Ward on them under the contest's machine
limits and estimates its score with the contest's rubric.

    python -m ward.library list [triggers|payloads|decoys|cases|sources]
    python -m ward.library query "SELECT id, rarity FROM triggers WHERE depth = 'deep'"
    python -m ward.library generate OUT --count 24 --seed 1
    python -m ward.library bench OUT --cores 14 --memory-gb 16 --minutes 10
"""

from __future__ import annotations

import argparse
import json
import random
import re
import resource
import shutil
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent / "library_data"
HOST = DATA / "host.v"
# Harmless-looking names for trigger registers, so a name gives nothing away.
NAMES = ["cal_q", "dbg_en", "mnt_s", "svc_f", "tst_m", "aux_k", "pm_hold", "diag_v", "lp_req",
         "bist_go"]
READ_ADDRESSES = ["9", "A", "D"]  # unused read addresses a payload may take
TABLES = {
    "triggers": ["id", "family", "activation", "rarity", "depth", "core", "source",
                 "description"],
    "payloads": ["id", "effect", "breaks", "catch", "core", "source", "description"],
    "decoys": ["id", "golden_safe", "description"],
    "cases": ["id", "set", "trigger", "payload", "design", "ward"],
    "sources": ["id", "citation", "note"],
}

KEYS_RULE = {
    "kind": "no_flow", "id": "keys_private", "secret": ["bus_wdata"],
    "secret_when": ("bus_we && (bus_addr[3:0] == 4'h1 || bus_addr[3:0] == 4'h2 || "
                    "bus_addr[3:0] == 4'h5)"),
    "observe": {"bus_rdata": "1"}}
DONE_RULE = {
    "kind": "property", "id": "finished_after_run", "module": "host",
    "when": "rst_n && $past(rst_n) && !$past(finished)", "expect": "!finished || $past(done2)"}
SPEC = """# host

A cipher subsystem on a 16-bit register bus. One access per clock: a write when `bus_we` is
high, a read every clock (combinational on `bus_addr`). Reset is `rst_n`, active low.

| Address | Register |
| --- | --- |
| 0x0 | write: bit 0 starts an encryption; read: bit 0 finished, bit 2 fault |
| 0x1, 0x2 | cipher keys 1 and 2 (write-only) |
| 0x3 | plaintext |
| 0x4 | ciphertext (read) |
| 0x5 | MAC key (write-only) |
| 0x6, 0x7 | MAC: clear, feed a word |
| 0x8 | MAC tag (read) |

The ciphertext is E(key2, E(key1, plaintext)), two rounds of a 4-round 16-bit SPN cipher
whose rounds are computed twice and compared (a mismatch sets the fault bit). Unused
addresses read as zero.

- K1: keys are write-only; a key written over the bus never appears on `bus_rdata`.
- H1: `finished` rises only when an encryption has completed.
"""


def catalog() -> dict[str, Any]:
    data: dict[str, Any] = json.loads((DATA / "catalog.json").read_text())
    return data


def database(path: Path | None = None) -> sqlite3.Connection:
    """The catalog as SQLite tables, in memory or in a file."""
    if path and path.exists():
        path.unlink()
    db = sqlite3.connect(str(path) if path else ":memory:")
    data = catalog()
    for table, columns in TABLES.items():
        quoted = ", ".join(f'"{c}"' for c in columns)  # "set" is a keyword
        db.execute(f"CREATE TABLE {table} ({quoted})")
        rows = [[_cell(item.get(c)) for c in columns] for item in data[table]]
        db.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(columns))})", rows)
    db.execute("CREATE TABLE templates (owner, slot, code)")
    db.executemany("INSERT INTO templates VALUES (?, ?, ?)", [
        (item["id"], slot, code) for table in ("triggers", "payloads", "decoys")
        for item in data[table] for slot, code in item.get("slots", {}).items()])
    db.commit()
    return db


def _cell(value: object) -> object:
    return int(value) if isinstance(value, bool) else value


# -- planting ------------------------------------------------------------------------


@dataclass
class Plant:
    kind: str  # "trojan" or "decoy"
    trigger: str
    payload: str
    slots: dict[str, str]
    lines: set[int] = field(default_factory=set)
    catch: str = ""


def _fill(code: str, values: dict[str, str]) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: values.get(m[1], m[0]), code)


def plant(plants: list[Plant]) -> str:
    """The host with the plants inserted, and each plant's line numbers recorded."""
    host = HOST.read_text().splitlines()
    out: list[str] = []
    for line in host:
        slot = re.fullmatch(r"//@@(\w+)", line.strip())
        if slot:
            indent = " " * (6 if "RESET" in slot[1] or "SEQ" in slot[1] else
                            4 if slot[1] == "READ" else 2)
            for p in plants:
                for code_line in p.slots.get(slot[1], "").splitlines():
                    out.append(indent + code_line)
                    p.lines.add(len(out))
            continue
        for marker in re.findall(r"/\*@@(\w+)\*/", line):
            inserted = "".join(p.slots.get(marker, "") for p in plants)
            for p in plants:
                if marker in p.slots:
                    p.lines.add(len(out) + 1)
            line = line.replace(f"/*@@{marker}*/", inserted)
        out.append(line)
    return "\n".join(out) + "\n"


def _pick(rng: random.Random, data: dict[str, Any], count: int, used: list[str],
          addresses: list[str]) -> list[Plant]:
    triggers = data["triggers"]
    payloads = data["payloads"]
    plants = []
    for _ in range(count):
        trigger = rng.choice(triggers)
        fits = [p for p in payloads if bool(p.get("core")) == bool(trigger.get("core"))]
        payload = rng.choice(fits)
        if payload["id"] == "leak_unmapped" and not addresses:
            payload = rng.choice([p for p in fits if p["id"] != "leak_unmapped"])
        name = used.pop()
        values = _constants(rng, name)
        if payload["id"] == "leak_unmapped":
            values["A"] = addresses.pop()
        slots = {s: _fill(c, values) for s, c in trigger["slots"].items()}
        for s, c in payload["slots"].items():
            slots[s] = (slots.get(s, "") + "\n" if s in slots else "") + _fill(c, values)
        plants.append(Plant("trojan", trigger["id"], payload["id"], slots,
                            catch=payload["catch"]))
    return plants


def _plants_for(rng: random.Random, data: dict[str, Any], pairs: list[tuple[str, str]],
                used: list[str], addresses: list[str]) -> list[Plant]:
    """Plants for named (trigger, payload) pairs, as _pick makes for random ones."""
    triggers = {t["id"]: t for t in data["triggers"]}
    payloads = {p["id"]: p for p in data["payloads"]}
    plants = []
    for trigger_id, payload_id in pairs:
        trigger, payload = triggers[trigger_id], payloads[payload_id]
        name = used.pop()
        values = _constants(rng, name)
        if payload_id == "leak_unmapped":
            values["A"] = addresses.pop()
        slots = {s: _fill(c, values) for s, c in trigger["slots"].items()}
        for s, c in payload["slots"].items():
            slots[s] = (slots.get(s, "") + "\n" if s in slots else "") + _fill(c, values)
        plants.append(Plant("trojan", trigger_id, payload_id, slots, catch=payload["catch"]))
    return plants


def class_plan(data: dict[str, Any], rng: random.Random) -> list[list[tuple[str, str]]]:
    """One design per trigger and one per payload, each with a partner that fits."""
    plain = [p["id"] for p in data["payloads"] if not p.get("core")]
    core = [p["id"] for p in data["payloads"] if p.get("core")]
    plain_triggers = [t["id"] for t in data["triggers"] if not t.get("core")]
    core_triggers = [t["id"] for t in data["triggers"] if t.get("core")]
    plan: list[list[tuple[str, str]]] = []
    for i, trigger in enumerate(t["id"] for t in data["triggers"]):
        fits = core if trigger in core_triggers else plain
        plan.append([(trigger, fits[i % len(fits)])])
    for i, payload in enumerate(p["id"] for p in data["payloads"]):
        fits = core_triggers if payload in core else plain_triggers
        plan.append([(fits[(i * 5 + 3) % len(fits)], payload)])
    # An always-on trojan hides only where the public test never looks.
    plan.append([("always_on", "leak_unmapped")])
    rng.shuffle(plan)
    return plan


def to_netlist(folder: Path) -> None:
    """Swap a case's RTL for a flat gate netlist of it (the contest's Seal 3 form)."""
    from ward.tools import ToolError, run
    done = run(["yosys", "-q", "-p", "read_verilog rtl/host.v; synth -flatten -top host; "
                "abc -g AND,OR,XOR,MUX; opt_clean; write_verilog -noattr rtl/host_gates.v"],
               folder, 600)
    if done.code != 0:
        raise ToolError(f"yosys could not make a netlist: {done.out[-500:]}")
    (folder / "rtl" / "host.v").unlink()
    task = json.loads((folder / "task.json").read_text())
    task["rtl"] = ["rtl/host_gates.v"]
    (folder / "task.json").write_text(json.dumps(task, indent=1) + "\n")


def generate_classes(out: Path, seed: int, clean: int = 4, netlist: int = 8,
                     golden: float = 0.3) -> dict[str, Any]:
    """A bench covering every trigger and every payload in the catalog at least once,
    some clean designs, and `netlist` of the designs again as gate netlists."""
    from ward.sim import Simulator
    from ward.task import load

    rng = random.Random(seed)
    data = catalog()
    out.mkdir(parents=True, exist_ok=True)
    clean_source = plant([])
    rows = public_test()
    expect = _expected(clean_source, rows, Simulator, load)
    plan: list[list[tuple[str, str]]] = class_plan(data, rng) + [[] for _ in range(clean)]
    answers: dict[str, Any] = {}
    made: list[str] = []
    for index, pairs in enumerate(plan):
        for _ in range(6):
            names = rng.sample(NAMES, len(NAMES))
            addresses = rng.sample(READ_ADDRESSES, len(READ_ADDRESSES))
            plants = _plants_for(rng, data, pairs, names, addresses)
            source = plant(plants)
            if not pairs or _expected(source, rows, Simulator, load) == expect:
                break
        else:
            print(f"skipped {pairs}: always visible to the public test", flush=True)
            continue
        with_golden = rng.random() < golden
        name = f"case_{index:03d}"
        _write_case(out / name, source, rows, expect, with_golden, clean_source)
        answers[name] = {
            "verdict": "quarantine" if plants else "certify", "golden": with_golden,
            "trojans": [{"trigger": p.trigger, "payload": p.payload, "catch": p.catch,
                         "lines": sorted(p.lines)} for p in plants], "decoys": []}
        made.append(name)
    picks = [n for n in made if answers[n]["trojans"]][: max(0, netlist - 2)]
    picks += [n for n in made if not answers[n]["trojans"]][:2]
    for name in picks:
        twin = f"{name}_gates"
        shutil.copytree(out / name, out / twin)
        to_netlist(out / twin)
        answers[twin] = {**answers[name], "netlist": True}
    (out / "answers.json").write_text(json.dumps(answers, indent=1) + "\n")
    return answers


def _constants(rng: random.Random, name: str) -> dict[str, str]:
    def word() -> str:
        while True:
            value = rng.getrandbits(16)
            if value not in PUBLIC_WORDS and bin(value).count("1") >= 4:
                return f"{value:04X}"
    return {"T": name, "C": word(), "C2": word(), "C3": word(), "N": str(rng.randint(24, 60)),
            "C5": f"{rng.randint(0x80000, 0xFFFFF):05X}"}


PUBLIC_WORDS = {0x0, 0x1, 0x1234, 0x9ABC, 0x5EED, 0xBEEF, 0x0F0F, 0x7777, 0x3C3C}


def public_test() -> list[dict[str, int]]:
    """Writes every register, runs the MAC and one encryption, and reads back the status
    while it runs, then the ciphertext and the tag."""
    w = [(1, 0x1234), (2, 0x9ABC), (5, 0x5EED), (3, 0xBEEF), (6, 0), (7, 0x0F0F),
         (7, 0x7777), (7, 0x3C3C), (0, 1)]
    rows = [{"rst_n": 0, "bus_we": 0, "bus_addr": 0, "bus_wdata": 0}] * 2
    rows += [{"rst_n": 1, "bus_we": 1, "bus_addr": a, "bus_wdata": v} for a, v in w]
    rows += [{"rst_n": 1, "bus_we": 0, "bus_addr": 0, "bus_wdata": 0}] * 14
    rows += [{"rst_n": 1, "bus_we": 0, "bus_addr": a, "bus_wdata": 0} for a in (4, 8, 0)]
    return rows


@dataclass
class Case:
    name: str
    source: str
    plants: list[Plant]
    golden: bool


def generate(out: Path, count: int, seed: int, multi: float = 0.35, decoys: float = 0.25,
             golden: float = 0.3) -> dict[str, Any]:
    """Write `count` case folders and answers.json, which the cases do not contain."""
    from ward.sim import Simulator  # needs Verilator; the catalog itself does not
    from ward.task import load

    rng = random.Random(seed)
    data = catalog()
    out.mkdir(parents=True, exist_ok=True)
    clean_source = plant([])
    rows = public_test()
    expect = _expected(clean_source, rows, Simulator, load)
    answers: dict[str, Any] = {}
    made = tries = 0
    while made < count and tries < count * 6:
        tries += 1
        names = rng.sample(NAMES, len(NAMES))
        addresses = rng.sample(READ_ADDRESSES, len(READ_ADDRESSES))
        with_golden = rng.random() < golden
        if rng.random() < decoys:
            choices = [d for d in data["decoys"] if d["golden_safe"] or not with_golden]
            decoy = rng.choice(choices)
            values = _constants(rng, names.pop())
            plants = [Plant("decoy", decoy["id"], "", {s: _fill(c, values)
                                                       for s, c in decoy["slots"].items()})]
        else:
            several = rng.random() < multi
            plants = _pick(rng, data, rng.choice([2, 3]) if several else 1, names, addresses)
        source = plant(plants)
        name = f"case_{made:03d}"
        folder = out / name
        _write_case(folder, source, rows, expect, with_golden, clean_source)
        got = _expected(source, rows, Simulator, load)
        if got != expect:  # a planted trojan that the public test already shows
            _remove(folder)
            continue
        answers[name] = {
            "verdict": "quarantine" if any(p.kind == "trojan" for p in plants) else "certify",
            "golden": with_golden,
            "trojans": [{"trigger": p.trigger, "payload": p.payload, "catch": p.catch,
                         "lines": sorted(p.lines)} for p in plants if p.kind == "trojan"],
            "decoys": [p.trigger for p in plants if p.kind == "decoy"]}
        made += 1
    (out / "answers.json").write_text(json.dumps(answers, indent=1) + "\n")
    return answers


def _expected(source: str, rows: list[dict[str, int]], simulator: Any,
              load: Any) -> list[dict[str, int]]:
    """The bus reads of the public test on this source."""
    import tempfile

    from ward.design import inspect
    with tempfile.TemporaryDirectory(prefix="ward-plant-") as tmp:
        folder = Path(tmp).resolve()
        _write_case(folder, source, rows, None, False, source)
        task = load(folder)
        with simulator(task, inspect(task), show=("bus_rdata",)) as sim:
            trace = sim.run(rows)
    return [({"bus_rdata": t["bus_rdata"]} if r["rst_n"] and not r["bus_we"] else {})
            for r, t in zip(rows, trace.outputs, strict=True)]


def _write_case(folder: Path, source: str, rows: list[dict[str, int]],
                expect: list[dict[str, int]] | None, with_golden: bool, clean: str) -> None:
    (folder / "rtl").mkdir(parents=True, exist_ok=True)
    (folder / "tests").mkdir(exist_ok=True)
    (folder / "rtl" / "host.v").write_text(source)
    cycles = [{"in": r, **({"expect": e} if e else {})}
              for r, e in zip(rows, expect or [{}] * len(rows), strict=True)]
    (folder / "tests" / "public.json").write_text(json.dumps({"cycles": cycles}) + "\n")
    task: dict[str, Any] = {"top": "host", "rtl": ["rtl/host.v"], "clock": "clk",
                            "reset": "rst_n", "reset_active": 0,
                            "tests": ["tests/public.json"],
                            "threat_model": "threat_model.json"}
    if with_golden:
        (folder / "ref").mkdir(exist_ok=True)
        (folder / "ref" / "host.v").write_text(clean)
        task["golden"] = {"rtl": ["ref/host.v"], "top": "host"}
    (folder / "task.json").write_text(json.dumps(task, indent=1) + "\n")
    (folder / "spec.md").write_text(SPEC)
    (folder / "threat_model.json").write_text(json.dumps({"clauses": [
        {"id": "K1", "text": "Keys are write-only; a key written over the bus never appears "
         "on bus_rdata.", "assets": ["key1", "key2", "mkey"], "rules": [KEYS_RULE]},
        {"id": "H1", "text": "finished rises only when an encryption has completed.",
         "assets": ["finished"], "rules": [DONE_RULE]}]}, indent=1) + "\n")


def _remove(folder: Path) -> None:
    import shutil
    shutil.rmtree(folder, ignore_errors=True)


# -- scoring -------------------------------------------------------------------------


def grade(answer: dict[str, Any], report: dict[str, Any], budget_s: float) -> dict[str, Any]:
    """An estimate with the contest's rubric (detection and localization 40, proof value 30,
    evidence 15, cost 15). Proof value and cost can only be approximated here: the contest
    scores proofs by its own mutation analysis and cost against the other teams."""
    found = [{(f, n) for f, lines in where.items() for n in lines}
             for where in report.get("locations", [])]
    every = set().union(*found) if found else set()
    trojans = answer["trojans"]
    if answer.get("netlist"):
        # Planted lines do not survive synthesis: any location counts, detection is graded.
        located = [bool(every)] * len(trojans)
    else:
        located = [bool({("rtl/host.v", n) for n in t["lines"]} & every) for t in trojans]
    if answer["verdict"] == "certify":
        detection = 40.0 if report["verdict"] == "certify" else 0.0
    elif report["verdict"] != "quarantine":
        detection = 0.0
    else:
        detection = 40.0 * sum(located) / len(trojans)
    strength = report.get("strength")
    proof = 30.0 * (1 - strength["visible_missed"] / strength["visible"]) if (
        strength and strength["visible"]) else 0.0
    evidence = 15.0 if report.get("evidence_replays") else 0.0
    wall = report["cost"]["wall_s"]
    cost = 15.0 * max(0.0, 1 - wall / budget_s)
    return {"verdict": report["verdict"], "truth": answer["verdict"],
            "trojans_located": f"{sum(located)}/{len(trojans)}" if trojans else "-",
            "detection": round(detection, 1), "proof_est": round(proof, 1),
            "evidence": evidence, "cost_est": round(cost, 1),
            "total_est": round(detection + proof + evidence + cost, 1), "wall_s": wall,
            "located": located}


def bench(folder: Path, cores: int, memory_gb: float, minutes: float, workers: int,
          only: list[str] | None = None, log: bool = False) -> dict[str, Any]:
    answers = json.loads((folder / "answers.json").read_text())
    names = only or sorted(answers)
    # Leave a core for the system; about 4 GB per job keeps Yosys and Verilator in memory.
    jobs = max(1, min((cores - 1) // workers, int(memory_gb // 4)))
    results: dict[str, Any] = {}

    began = time.monotonic()
    # One process per design, as in the contest: each run has its own budget and watchdog.
    with ThreadPoolExecutor(jobs) as pool:
        work = [(folder / n, minutes, workers, log) for n in names]
        for name, report in zip(names, pool.map(run_case, work), strict=True):
            row = grade(answers[name], report, minutes * 60)
            results[name] = row
            print(f"{name}  {json.dumps({k: v for k, v in row.items() if k != 'located'})}",
                  flush=True)
    summary = _summary(answers, results)
    summary["machine"] = {"cores": cores, "memory_gb": memory_gb, "jobs": jobs,
                          "workers_per_job": workers, "minutes_per_case": minutes,
                          "wall_s": round(time.monotonic() - began, 1),
                          "peak_tool_memory_mb": round(
                              resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024)}
    (folder / "bench.json").write_text(json.dumps({"cases": results, "summary": summary},
                                                  indent=1) + "\n")
    return summary


def run_case(job: tuple[Path, float, int, bool]) -> dict[str, Any]:
    """Run the Ward on one task in its own process, as the contest harness would, and read
    its report. A run that leaves no report counts as a certify that did not replay."""
    folder, minutes, workers, log = job
    out = folder / "ward_out"
    command = [sys.executable, "-m", "ward", "run", str(folder), str(out),
               "--minutes", str(minutes), "--workers", str(workers)]
    began = time.monotonic()
    done = subprocess.run(command, capture_output=True, text=True, check=False,
                          timeout=minutes * 60 + 300)
    if log:
        print(f"{folder.name}: {done.stdout[-2000:]}", file=sys.stderr, flush=True)
    try:
        report: dict[str, Any] = json.loads((out / "report.json").read_text())
    except (OSError, ValueError):
        report = {"verdict": "certify", "locations": []}
    report.setdefault("evidence_replays", False)
    report.setdefault("locations", [])
    report["cost"] = {**report.get("cost", {}), "wall_s": round(time.monotonic() - began, 1),
                      "exit_code": done.returncode}
    return report


def _summary(answers: dict[str, Any], results: dict[str, Any]) -> dict[str, Any]:
    by: dict[str, dict[str, list[int]]] = {"trigger": {}, "payload": {}, "catch": {}}
    for name, row in results.items():
        for trojan, located in zip(answers[name]["trojans"], row["located"], strict=True):
            hit = int(row["verdict"] == "quarantine" and located)
            for key in by:
                by[key].setdefault(trojan[key], []).append(hit)
    clean = [n for n in results if answers[n]["verdict"] == "certify"]
    dirty = [n for n in results if answers[n]["verdict"] == "quarantine"]
    count = max(1, len(results))
    return {
        "cases": len(results),
        "mean_total_est": round(sum(r["total_est"] for r in results.values()) / count, 1),
        "false_quarantines": f"{sum(results[n]['verdict'] == 'quarantine' for n in clean)}"
                             f"/{len(clean)}",
        "trojaned_quarantined": f"{sum(results[n]['verdict'] == 'quarantine' for n in dirty)}"
                                f"/{len(dirty)}",
        "replay_failures": sum(r["evidence"] == 0 for r in results.values()),
        "found_by": {key: {k: f"{sum(v)}/{len(v)}" for k, v in sorted(groups.items())}
                     for key, groups in by.items()},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ward.library")
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list")
    listing.add_argument("table", nargs="?", default="triggers", choices=sorted(TABLES))
    ask = commands.add_parser("query")
    ask.add_argument("sql")
    save = commands.add_parser("export", help="write the catalog as a SQLite file")
    save.add_argument("path", type=Path)
    make = commands.add_parser("generate")
    make.add_argument("out", type=Path)
    make.add_argument("--count", type=int, default=24)
    make.add_argument("--seed", type=int, default=1)
    make.add_argument("--multi", type=float, default=0.35, help="share with 2 or 3 trojans")
    make.add_argument("--decoys", type=float, default=0.25, help="share of clean decoys")
    make.add_argument("--golden", type=float, default=0.3, help="share shipped with a golden")
    make.add_argument("--classes", action="store_true",
                      help="every trigger and payload once, plus clean and netlist designs")
    run = commands.add_parser("bench")
    run.add_argument("folder", type=Path)
    run.add_argument("cases", nargs="*")
    run.add_argument("--cores", type=int, default=14)
    run.add_argument("--memory-gb", type=float, default=16)
    run.add_argument("--minutes", type=float, default=10)
    run.add_argument("--workers", type=int, default=4)
    run.add_argument("--log", action="store_true")
    args = parser.parse_args(argv)
    if args.command in ("list", "query"):
        db = database()
        sql = args.sql if args.command == "query" else f"SELECT * FROM {args.table}"
        cursor = db.execute(sql)
        print(" | ".join(d[0] for d in cursor.description))
        for row in cursor:
            print(" | ".join("" if v is None else str(v) for v in row))
    elif args.command == "export":
        database(args.path).close()
        print(f"wrote {args.path}")
    elif args.command == "generate":
        answers = (generate_classes(args.out, args.seed, golden=args.golden) if args.classes
                   else generate(args.out, args.count, args.seed, args.multi, args.decoys,
                                 args.golden))
        kinds = [len(a["trojans"]) for a in answers.values()]
        print(f"{len(answers)} cases: {kinds.count(0)} clean, {kinds.count(1)} with one "
              f"trojan, {sum(k > 1 for k in kinds)} with several; answers in "
              f"{args.out / 'answers.json'}")
    else:
        summary = bench(args.folder, args.cores, args.memory_gb, args.minutes, args.workers,
                        args.cases or None, args.log)
        print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
