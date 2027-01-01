"""Properties, and how they are attached to a design.

Open-source Yosys accepts immediate assertions only, so a property is a condition
sampled at the clock edge: whenever `when` holds, `expect` must hold. It is written
into a copy of the module it talks about, which lets it name internal signals. The
same text serves the simulator and the solver.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ward.svref import helpers
from ward.task import Task

READMEM = re.compile(r'(\$readmem[hb]\s*\(\s*)"([^"/][^"]*)"')


class PropertyError(ValueError):
    """A property is malformed or names a module the design does not have."""


# Properties are data from an evidence file; they must stay plain expressions.
_FORBIDDEN = re.compile(r"[`;\"\\]|\$(?!past\b|stable\b|changed\b|rose\b|fell\b)|//|/\*")
MODULE = re.compile(r"\bmodule\s+(?:automatic\s+)?(\w+)\b.*?\bendmodule\b", re.S)
_NAME = re.compile(r"[A-Za-z_]\w*\Z")


def check_name(name: str) -> None:
    if not _NAME.match(name):
        raise PropertyError(f"not a plain name: {name!r}")


def check_expression(owner: str, expr: str) -> None:
    if not expr.strip() or _FORBIDDEN.search(expr):
        raise PropertyError(f"{owner}: expression not allowed: {expr!r}")
    depth = 0
    for char in expr:
        depth += (char == "(") - (char == ")")
        if depth < 0:
            break
    if depth != 0:
        raise PropertyError(f"{owner}: unbalanced parentheses: {expr!r}")


@dataclass(frozen=True)
class Property:
    id: str
    clause: str
    module: str
    when: str
    expect: str

    def __post_init__(self) -> None:
        for name in (self.id, self.module):
            check_name(name)
        for expr in (self.when, self.expect):
            check_expression(self.id, expr)

    def to_json(self) -> dict[str, Any]:
        return {"kind": "property", **asdict(self)}

    @staticmethod
    def from_json(raw: dict[str, Any]) -> Property:
        try:
            fields = ("id", "clause", "module", "when", "expect")
            return Property(**{k: str(raw[k]) for k in fields})
        except KeyError as exc:
            raise PropertyError(f"property is missing {exc}") from exc


def blank_comments(text: str) -> str:
    """Replace comments and strings with spaces, keeping every offset."""
    pattern = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"", re.S)
    return pattern.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text)


def _block(prop: Property, clock: str) -> str:
    return f"""
`ifdef WARD_{prop.id}
  reg ward_live_{prop.id} = 1'b0;
`ifdef WARD_SIM
  reg ward_seen_{prop.id} = 1'b0;
`endif
  always @(posedge {clock}) ward_live_{prop.id} <= 1'b1;
  always @(posedge {clock}) if (ward_live_{prop.id} && ({prop.when})) begin
`ifdef WARD_SIM
    if (!ward_seen_{prop.id}) $display("WARD_APPLIES {prop.id} %0t", $time);
    ward_seen_{prop.id} <= 1'b1;
    if (!({prop.expect})) $display("WARD_VIOLATION {prop.id} %0t", $time);
`elsif WARD_COVER
    cover (1'b1);
`else
    assert ({prop.expect});
`endif
  end
`endif
"""


def _line(prop: Property, clock: str) -> str:
    """The property as registers that hold its result, on one line so that no line moves."""
    live, on, bad = (f"ward_{kind}_{prop.id}" for kind in ("live", "on", "bad"))
    return (f" (* keep *) reg {on} = 1'b0; (* keep *) reg {bad} = 1'b0; reg {live} = 1'b0;"
            f" always @(posedge {clock}) begin {live} <= 1'b1;"
            f" {on} <= {live} && ({prop.when});"
            f" {bad} <= {live} && ({prop.when}) && !({prop.expect}); end ")


def _full_path(folder: Path) -> Callable[[re.Match[str]], str]:
    def full(match: re.Match[str]) -> str:
        return f'{match[1]}"{(folder / match[2]).resolve()}"'

    return full


def _clock(module: str, clock: str) -> str:
    """The design's clock, or inside a module that names it otherwise, its usual edge."""
    if re.search(rf"\b{re.escape(clock)}\b", module):
        return clock
    edges = Counter(re.findall(r"posedge\s+(\w+)", module))
    return edges.most_common(1)[0][0] if edges else clock


def attach(task: Task, props: list[Property], dest: Path, gates: bool = False) -> list[Path]:
    """Copy the design into `dest` with `props` added; returns the new files.

    With `gates`, a property is not checked but leaves its result in a register.
    """
    placed: set[str] = set()
    paths = []
    for index, source in enumerate(task.rtl_paths()):
        text = source.read_text(errors="replace")
        plain = blank_comments(text)
        inserts: list[tuple[int, str]] = []
        for match in MODULE.finditer(plain):
            end = match.end() - len("endmodule")
            write = _line if gates else _block
            clock = _clock(match[0], task.clock)
            mine = [p for p in props if p.module == match[1]]
            block = "".join(write(p, clock) for p in mine)
            block += helpers([e for p in mine for e in (p.when, p.expect)])
            placed.update(p.id for p in props if p.module == match[1])
            if match[1] == task.top and not gates and task.has_reset:
                block += f"\n`ifdef FORMAL\n  initial assume ({task.in_reset()});\n`endif\n"
            inserts.append((end, block))
        for end, block in reversed(inserts):
            text = text[:end] + block + text[end:]
        # The copy lives elsewhere, so files the source loads must be named in full.
        text = READMEM.sub(_full_path(source.parent), text)
        # Two sources may share a file name in different folders.
        path = dest / f"{index:03d}_{source.name}"
        path.write_text(text)
        paths.append(path)
    missing = [p.id for p in props if p.id not in placed]
    if missing:
        raise PropertyError(f"no such module for: {', '.join(missing)}")
    return paths
