"""The offline trojan catalog and the benchmarks planted from it."""

import json
from pathlib import Path

from ward.library import (
    Plant,
    catalog,
    database,
    generate,
    grade,
    plant,
)


def test_catalog_loads_into_sqlite_and_answers_queries() -> None:
    db = database()
    deep = {row[0] for row in db.execute("SELECT id FROM triggers WHERE depth LIKE '%deep%'")}
    assert {"start_counter", "cycle_bomb"} <= deep
    templates = db.execute("SELECT count(*) FROM templates").fetchone()[0]
    assert templates > 30
    data = catalog()
    for item in data["triggers"] + data["payloads"] + data["decoys"]:
        assert item["slots"], item["id"]
    sources = {s["id"] for s in data["sources"]}
    assert all(t["source"] in sources for t in data["triggers"] + data["payloads"])


def test_planting_records_lines_and_leaves_no_markers() -> None:
    trigger = next(t for t in catalog()["triggers"] if t["id"] == "knock2")
    payload = next(p for p in catalog()["payloads"] if p["id"] == "leak_status")
    values = {"T": "cal_q", "C": "1111", "C2": "2222"}
    slots = {s: c.replace("{T}", "cal_q").replace("{C}", values["C"])
             .replace("{C2}", values["C2"]) for s, c in {**trigger["slots"]}.items()}
    slots.update({s: c.replace("{T}", "cal_q") for s, c in payload["slots"].items()})
    p = Plant("trojan", "knock2", "leak_status", slots)
    source = plant([p])
    assert "@@" not in source
    lines = source.splitlines()
    assert any("16'h2222" in lines[n - 1] for n in p.lines)
    assert any("cal_q ? key2" in lines[n - 1] for n in p.lines)


def test_generated_cases_are_quiet_on_their_public_test(tmp_path: Path) -> None:
    answers = generate(tmp_path, 3, seed=5, multi=0.5, decoys=0.3)
    assert len(answers) == 3
    on_disk = json.loads((tmp_path / "answers.json").read_text())
    assert on_disk == answers
    for name, answer in answers.items():
        folder = tmp_path / name
        assert (folder / "task.json").is_file()
        # The case folder says nothing about what was planted.
        text = " ".join(p.read_text() for p in folder.rglob("*") if p.is_file())
        assert "trojan" not in text.lower() and "decoy" not in text.lower()
        assert answer["verdict"] in ("certify", "quarantine")


def test_scoring_follows_the_contest_rubric() -> None:
    answer = {"verdict": "quarantine", "trojans": [{"lines": [10]}, {"lines": [20]}]}
    report = {"verdict": "quarantine", "locations": [{"rtl/host.v": [10, 11]}],
              "evidence_replays": True, "cost": {"wall_s": 60},
              "strength": {"visible": 10, "visible_missed": 5}}
    row = grade(answer, report, 600)
    assert row["detection"] == 20.0 and row["evidence"] == 15.0
    assert row["proof_est"] == 15.0 and row["cost_est"] == 13.5
    clean = {"verdict": "certify", "trojans": []}
    assert grade(clean, report, 600)["detection"] == 0.0  # a false quarantine
