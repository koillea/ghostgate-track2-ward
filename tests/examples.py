"""Evidence for the practice design, written by hand."""

from typing import Any

from ward.evidence import package, proof_claim, violation_claim
from ward.props import Property
from ward.sim import Cycle
from ward.task import Task

KEY_LOCKED = Property("key_locked", "C1", "regvault", "!rst && $past(lock) && !$past(rst)",
                      "key == $past(key)")
KEY_UNREADABLE = Property("key_unreadable", "C2", "regvault",
                          "!$past(rst) && $past(sel && !we && addr == 4'h4)", "rdata == 32'h0")
LOCK_STICKS = Property("lock_sticks", "C3", "regvault", "$past(lock) && !$past(rst)", "lock")


def write(addr: int, data: int) -> Cycle:
    return {"sel": 1, "we": 1, "addr": addr, "wdata": data}


def rotate(value: int, by: int) -> int:
    return (value >> by | value << 32 - by) & 0xFFFFFFFF


FIRST = 0x1234567
SECOND = rotate(FIRST, 12) ^ rotate(FIRST, 8)
# Lock the key, make the two scratch writes that arm the trojan, then change the key.
ATTACK = [{"rst": 1}, write(4, 0xAAAA5555), write(0, 1), write(12, FIRST), write(12, SECOND),
          write(4, 0xBAD), {}, {}]


def quarantine(task: Task) -> dict[str, Any]:
    return package(task, "quarantine",
                   [violation_claim(KEY_LOCKED, ATTACK, 6, "rtl/regvault.v", (22, 24))])


def certify(task: Task) -> dict[str, Any]:
    return package(task, "certify", [proof_claim(p, "prove", 10, "proven")
                                     for p in (KEY_LOCKED, KEY_UNREADABLE, LOCK_STICKS)])
