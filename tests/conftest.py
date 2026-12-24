import shutil
from pathlib import Path

import pytest

from ward.task import Task, load

PRACTICE = Path(__file__).resolve().parent.parent / "practice" / "regvault"


@pytest.fixture(scope="session", autouse=True)
def _tools() -> None:
    missing = [t for t in ("yosys", "sby", "verilator") if not shutil.which(t)]
    if missing:
        pytest.exit(f"not on PATH: {', '.join(missing)} (install OSS CAD Suite)", returncode=3)


@pytest.fixture(params=["clean", "trojaned", "changed"])
def any_task(request: pytest.FixtureRequest) -> Task:
    return load(PRACTICE / request.param)


@pytest.fixture
def clean() -> Task:
    return load(PRACTICE / "clean")


@pytest.fixture
def trojaned() -> Task:
    return load(PRACTICE / "trojaned")
