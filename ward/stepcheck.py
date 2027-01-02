"""Step properties from the reference ciphers: each clock, a cipher core's registers either
hold, load, or take exactly one standard round.

Mined properties (ward/mine.py) describe what a design does, so a fault that the design
carries everywhere is part of what they describe. These compare with the standard
instead. The registers are found by watching ordinary runs: registers whose next value
is a reference step of current values (a round, a key-schedule step, the final result),
under conditions the runs show. The solver then proves each guess, as for mined
properties; a guess that does not hold is dropped, never taken as a finding.

A cipher is a list of relations. Each says: a register of some width takes this value,
computed from these registers a clock earlier (or, for "now", in the same clock), where
one argument may be a round counter, found with its offset.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable
from dataclasses import dataclass

from ward.ciphers import _PERM, _SBOX, _rol, _ror
from ward.design import Design, Scope
from ward.mine import GENERATED, SUPPORT, Samples, _guards, _literals, _mask
from ward.props import Property
from ward.task import Task

COUNTER = 8  # widest register taken for a round counter
TUPLES = 4000  # register tuples tried per relation
M32 = (1 << 32) - 1


def _present_round(s: int, k: int) -> int:
    t = s ^ (k >> 16)
    t = sum(_SBOX[(t >> (4 * i)) & 0xF] << (4 * i) for i in range(16))
    return sum(((t >> i) & 1) << _PERM[i] for i in range(64))


def _present_key(k: int, r: int) -> int:
    k = _rol(k, 61, 80)
    k = (_SBOX[k >> 76] << 76) | (k & ((1 << 76) - 1))
    return k ^ ((r & 31) << 15)


def _speck_l(k: int, l0: int, i: int) -> int:
    return ((k + _ror(l0, 8)) & M32) ^ (i & M32)


_DELTA = (0xC3EFE9DB, 0x44626B02, 0x79E27C8A, 0x78DF30EC)
_LEA_SHIFT = (1, 3, 6, 11)


def _lea_key(j: int) -> Callable[[int, int], int]:
    def step(t: int, i: int) -> int:
        return _rol((t + _rol(_DELTA[i % 4], (i + j) % 32)) & M32, _LEA_SHIFT[j])
    return step


def _bit(s: int, n: int) -> int:
    return (s >> (n - 1)) & 1  # the paper numbers state bits s1..s288


def _trivium_step(s: int) -> int:
    t1, t2, t3 = _bit(s, 66) ^ _bit(s, 93), _bit(s, 162) ^ _bit(s, 177), \
        _bit(s, 243) ^ _bit(s, 288)
    a1 = t1 ^ (_bit(s, 91) & _bit(s, 92)) ^ _bit(s, 171)
    a2 = t2 ^ (_bit(s, 175) & _bit(s, 176)) ^ _bit(s, 264)
    a3 = t3 ^ (_bit(s, 286) & _bit(s, 287)) ^ _bit(s, 69)
    low = (s & ((1 << 92) - 1)) << 1 | a3
    mid = ((s >> 93) & ((1 << 83) - 1)) << 1 | a1
    high = ((s >> 177) & ((1 << 110) - 1)) << 1 | a2
    return high << 177 | mid << 93 | low


def _trivium_z(s: int) -> int:
    return (_bit(s, 66) ^ _bit(s, 93) ^ _bit(s, 162) ^ _bit(s, 177)
            ^ _bit(s, 243) ^ _bit(s, 288))


@dataclass(frozen=True)
class Arg:
    width: int  # 0: a round counter
    now: bool = False  # the value in the same clock, not the one before


@dataclass(frozen=True)
class Relation:
    kind: str
    width: int  # of the register that takes the value
    args: tuple[Arg, ...]
    python: Callable[..., int]
    verilog: str  # helper function in ward/svref.py, or "" for a concatenation
    rounds: range = range(0)  # values the counter argument takes


@dataclass(frozen=True)
class Family:
    name: str
    relations: tuple[Relation, ...]


COUNT = Arg(0)
FAMILIES = (
    Family("present", (
        Relation("round", 64, (Arg(64), Arg(80)), _present_round, "ward_present_round"),
        Relation("schedule", 80, (Arg(80), COUNT), _present_key, "ward_present_key",
                 range(1, 32)),
        Relation("final", 64, (Arg(64), Arg(80)), lambda s, k: s ^ (k >> 16),
                 "ward_present_final"),
    )),
    Family("lea", (
        Relation("round", 32, (Arg(32), Arg(32), Arg(32, now=True), Arg(32, now=True)),
                 lambda a, b, ka, kb: _rol((a ^ ka) + (b ^ kb) & M32, 9), "ward_lea_x0"),
        Relation("round", 32, (Arg(32), Arg(32), Arg(32, now=True), Arg(32, now=True)),
                 lambda a, b, ka, kb: _ror((a ^ ka) + (b ^ kb) & M32, 5), "ward_lea_x1"),
        Relation("round", 32, (Arg(32), Arg(32), Arg(32, now=True), Arg(32, now=True)),
                 lambda a, b, ka, kb: _ror((a ^ ka) + (b ^ kb) & M32, 3), "ward_lea_x2"),
        *(Relation("schedule", 32, (Arg(32), COUNT), _lea_key(j), f"ward_lea_t{j}",
                   range(0, 24)) for j in range(4)),
        Relation("final", 128, (Arg(32), Arg(32), Arg(32), Arg(32)),
                 lambda a, b, c, d: a << 96 | b << 64 | c << 32 | d, ""),
    )),
    Family("trivium", (
        Relation("round", 288, (Arg(288),), _trivium_step, "ward_trivium_step"),
        Relation("final", 1, (Arg(288),), _trivium_z, "ward_trivium_z"),
    )),
    Family("speck", (
        Relation("round", 32, (Arg(32), Arg(32), Arg(32)),
                 lambda x, y, k: ((_ror(x, 8) + y) & M32) ^ k, "ward_speck_x"),
        Relation("mix", 32, (Arg(32), Arg(32, now=True)),
                 lambda y, x: _rol(y, 3) ^ x, "ward_speck_y"),
        Relation("schedule", 32, (Arg(32), Arg(32), COUNT),
                 lambda k, l0, i: _rol(k, 3) ^ _speck_l(k, l0, i), "ward_speck_key",
                 range(0, 27)),
        Relation("expand", 32, (Arg(32), Arg(32), COUNT), _speck_l, "ward_speck_l",
                 range(0, 27)),
        Relation("final", 64, (Arg(32), Arg(32)), lambda a, b: a << 32 | b, ""),
    )),
)


def clause_for(task: Task) -> str | None:
    """The clause a step property serves: that results match the standard, else the first."""
    from ward.reference import equivalence_rules  # noqa: PLC0415 - avoids an import cycle

    named = equivalence_rules(task)
    if named:
        return named[0][1]
    return task.clauses[0].id if task.clauses else None


def _widths(scope: Scope) -> set[int]:
    return {scope.widths[r] for r in scope.registers if r in scope.widths}


def scopes_for(design: Design) -> list[Scope]:
    """Modules used once that hold registers as wide as some cipher's round needs."""
    return [s for s in design.scopes
            if any({a.width for a in f.relations[0].args} | {f.relations[0].width}
                   <= _widths(s) for f in FAMILIES)]


GLUE = Family("glue", ())
DATA = 32  # narrowest signal taken for a data path in glue logic
PEERS = 24  # same-width signals compared with one target
MIXED = 10  # registers tried in pairs for a result that XORs two of them


def parents(design: Design) -> list[Scope]:
    """Modules used once that hold instances of other modules: the glue between cores."""
    paths = {p for _, ps in design.places for p in ps}
    return [s for s in design.scopes
            if any(p.startswith(s.path + ".") and p.count(".") == s.path.count(".") + 1
                   for p in paths)]


def guesses(task: Task, design: Design, scope: Scope, samples: Samples,
            clause: str) -> list[tuple[Property, int]]:
    found: list[tuple[Property, int]] = []
    for family in FAMILIES:
        found += _Learner(task, design, scope, samples, clause, family).run(len(found))
    if scope in parents(design):
        found += _Learner(task, design, scope, samples, clause, GLUE).glue(len(found))
    return found


class _Learner:
    def __init__(self, task: Task, design: Design, scope: Scope, samples: Samples,
                 clause: str, family: Family) -> None:
        self.task, self.scope, self.clause, self.family = task, scope, clause, family
        self.values, follows = samples.values, samples.follows
        self.size = len(follows)
        self.everything = _mask(iter(follows))
        self.awake = ""
        if design.instant_reset and task.reset in scope.widths:
            self.awake = f"!({task.in_reset()}) && "
            self.everything &= _mask(v != task.reset_active for v in self.values[task.reset])
        self.literals = {t: w << 1 for t, w in _literals(scope, samples, task.clock).items()}
        regs = sorted(r for r in scope.registers if r in scope.widths)
        self.regs = regs
        self.counters = [r for r in regs if 1 < scope.widths[r] <= COUNTER]
        self.found: list[tuple[Property, int]] = []
        self._seen: dict[str, list[int]] = {}

    def _changed(self, reg: str) -> list[int]:
        if reg not in self._seen:
            v = self.values[reg]
            self._seen[reg] = [i for i in range(1, self.size) if v[i] != v[i - 1]]
        return self._seen[reg]

    def _matches(self, rel: Relation, target: str,
                 combo: tuple[str, ...], counter: tuple[str, int] | None) -> list[int]:
        changed = self._changed(target)
        # Most tuples fail at once: try a few changes before all of them.
        if len(changed) > 24:
            probe = self._hits(rel, target, combo, counter, changed[:12])
            if len(probe) < 4:
                return probe
        return self._hits(rel, target, combo, counter, changed)

    def _hits(self, rel: Relation, target: str, combo: tuple[str, ...],
              counter: tuple[str, int] | None, where: list[int]) -> list[int]:
        v = self.values
        hits = []
        for i in where:
            args = []
            for arg, name in zip(rel.args, combo, strict=True):
                if arg.width == 0:
                    assert counter
                    args.append(v[counter[0]][i - 1] + counter[1])
                else:
                    args.append(v[name][i if arg.now else i - 1])
            if v[target][i] == rel.python(*args):
                hits.append(i)
        return hits

    def run(self, start: int) -> list[tuple[Property, int]]:
        self.start = start
        involved: set[str] = set()
        guards_of: dict[str, list[str]] = {}
        for rel in self.family.relations:
            targets = [n for n in sorted(self.scope.registers | self.scope.outputs)
                       if self.scope.widths.get(n) == rel.width]
            pools = [self.counters[:1] if a.width == 0 else
                     [r for r in self.regs if self.scope.widths[r] == a.width]
                     for a in rel.args]
            for target in targets:
                if len(self._changed(target)) < 2:
                    continue
                tried = 0
                for combo in itertools.product(*pools):
                    tried += 1
                    if tried > TUPLES:
                        break
                    for counter in self._counters(rel, target, combo):
                        hits = self._matches(rel, target, combo, counter)
                        enough = 2 if rel.kind == "final" else SUPPORT
                        if len(hits) < enough:
                            continue
                        expect = f"{target} == {self._call(rel, combo, counter)}"
                        # A one-bit result often takes the value it holds, so for it,
                        # where the relation holds at all; for others, where it changed.
                        every = set(self._hits(rel, target, combo, counter,
                                               list(range(1, self.size)))
                                    if rel.width == 1 else hits)
                        self._add(rel.kind, _mask(i in every for i in range(self.size)),
                                  expect, target)
                        involved.update({target, *(c for c, a in zip(combo, rel.args,
                                                                      strict=True) if a.width)})
                        guards_of.setdefault(target, [])
                        break
        self._plain(sorted(involved))
        return self.found

    def glue(self, start: int) -> list[tuple[Property, int]]:
        """Data paths between cores: which signal feeds each input now, which result each
        register takes, and results that combine two registers by XOR."""
        self.start = start
        v, size, widths = self.values, self.size, self.scope.widths
        names = sorted(n for n, w in widths.items()
                       if w >= DATA and n != self.task.clock and not GENERATED.search(n))
        by_width: dict[int, list[str]] = {}
        for n in names:
            by_width.setdefault(widths[n], []).append(n)
        for target in names:
            peers = [n for n in by_width[widths[target]] if n != target][:PEERS]
            column = v[target]
            if target not in self.scope.registers:
                for other in peers:
                    same = _mask(a == b for a, b in zip(column, v[other], strict=True))
                    if 0 < same.bit_count() < size:
                        self._add_now(same, f"{target} == {other}", target)
                continue
            changed = self._changed(target)
            if len(changed) < 2:
                continue
            for other in peers:
                took = [i for i in changed if column[i] == v[other][i - 1]]
                if len(took) >= 2:
                    self._add("copy", _mask(i in set(took) for i in range(size)),
                              f"{target} == $past({other})", target)
            # Registers and inputs first: a result combines what was stored or given.
            held = sorted(peers, key=lambda n: n not in self.scope.registers
                          and n not in self.scope.inputs)
            for a, b in itertools.combinations(held[:MIXED], 2):
                took = [i for i in changed if column[i] == v[a][i - 1] ^ v[b][i - 1]]
                if len(took) >= 2:
                    self._add("mix", _mask(i in set(took) for i in range(size)),
                              f"{target} == ($past({a}) ^ $past({b}))", target)
            kept = _mask(i > 0 and column[i] == column[i - 1] for i in range(size))
            self._add("keep", kept, f"{target} == $past({target})")
        return self.found

    def _add_now(self, allowed: int, expect: str, varies: str) -> None:
        """A guard on the same clock, for a wire that equals another signal."""
        literals = {t: w >> 1 for t, w in self.literals.items()}
        everything = (1 << self.size) - 1
        for guard, where in _guards(literals, allowed, everything)[:2]:
            column = self.values[varies]
            if len({column[i] for i in range(self.size) if where >> i & 1}) < 2:
                continue
            name = f"step_glue_{self.scope.module}_feed_{self.start + len(self.found)}"
            self.found.append((Property(name, self.clause, self.scope.module,
                                        f"{self.awake}{guard}", expect), where.bit_count()))

    def _counters(self, rel: Relation, target: str,
                  combo: tuple[str, ...]) -> list[tuple[str, int] | None]:
        if not any(a.width == 0 for a in rel.args):
            return [None]
        options: list[tuple[str, int] | None] = []
        for c in self.counters:
            for off in range(-2, 3):
                options.append((c, off))
        return options

    def _call(self, rel: Relation, combo: tuple[str, ...],
              counter: tuple[str, int] | None) -> str:
        parts = []
        for arg, name in zip(rel.args, combo, strict=True):
            if arg.width == 0:
                assert counter
                c, off = counter
                w = self.scope.widths[c]
                parts.append(f"$past({c})" + (f" + {w}'d{off}" if off > 0 else
                                              f" - {w}'d{-off}" if off < 0 else ""))
            else:
                parts.append(name if arg.now else f"$past({name})")
        if not rel.verilog:
            return "{" + ", ".join(parts) + "}"
        return f"{rel.verilog}({', '.join(parts)})"

    def _plain(self, involved: list[str]) -> None:
        """Counter steps, loads from inputs, holds and word moves, for the registers that
        the relations found; each with a guard that the runs show."""
        v, size = self.values, self.size
        if not involved:
            return
        for c in self.counters:
            top = (1 << self.scope.widths[c]) - 1
            steps = _mask(i > 0 and v[c][i] == (v[c][i - 1] + 1) & top for i in range(size))
            if steps.bit_count() >= SUPPORT:
                self._add("count", steps, f"{c} == $past({c}) + {self.scope.widths[c]}'d1")
        data = [r for r in involved if r in self.scope.registers]
        # Word moves within a key schedule: r takes another register as it was.
        moves = []
        queue = list(data)
        while queue:
            r = queue.pop()
            for q in self.regs:
                if q != r and self.scope.widths[q] == self.scope.widths[r]:
                    moved = _mask(i > 0 and v[r][i] == v[q][i - 1] and v[r][i] != v[r][i - 1]
                                  for i in range(size))
                    if moved.bit_count() >= SUPPORT:
                        moves.append((f"{r} == $past({q})", moved))
                        if q not in data:
                            data.append(q)
                            queue.append(q)
        data.sort()
        holds = _mask(i > 0 and all(v[r][i] == v[r][i - 1] for r in data) for i in range(size))
        self._add("hold", holds, " && ".join(f"{r} == $past({r})" for r in data))
        # A load: each register takes a slice of an input port, in the same clock. The
        # register that loads most often sets the moments; others must load with it.
        changed = _mask(i > 0 and any(v[r][i] != v[r][i - 1] for r in data)
                        for i in range(size))
        options: list[tuple[int, str, int]] = []
        for r in data:
            w = self.scope.widths[r]
            best: tuple[int, str, int] | None = None
            for port in sorted(self.scope.inputs):
                pw = self.scope.widths.get(port, 0)
                for low in range(0, pw - w + 1, w if pw % w == 0 else pw):
                    took = _mask(i > 0 and v[r][i] == (v[port][i - 1] >> low) & ((1 << w) - 1)
                                 and v[r][i] != v[r][i - 1] for i in range(size)) & changed
                    text = port if w == pw else f"{port}[{low + w - 1}:{low}]"
                    if took.bit_count() >= 2 and (best is None
                                                  or took.bit_count() > best[0]):
                        best = (took.bit_count(), f"{r} == $past({text})", took)
            if best:
                options.append(best)
        options.sort(key=lambda o: -o[0])
        sources: list[str] = []
        loads = options[0][2] if options else 0
        for _, text, took in options:
            if (took & loads).bit_count() >= 0.8 * loads.bit_count():
                sources.append(text)
                loads &= took
        if sources and loads.bit_count() >= 2:
            self._add("load", loads, " && ".join(sources))
        for expect, where in moves:
            self._add("move", where, expect)
        # Results: an output that keeps its value outside the clocks that write it.
        for out in sorted(self.scope.registers | self.scope.outputs):
            if out in data or self.scope.widths.get(out, 0) < 32:
                continue
            kept = _mask(i > 0 and v[out][i] == v[out][i - 1] for i in range(size))
            if 0 < size - 1 - kept.bit_count() <= size // 8:
                self._add("keep", kept, f"{out} == $past({out})")

    def _add(self, kind: str, allowed: int, expect: str, varies: str | None = None) -> None:
        """`varies`: a register that must take more than one value where the guard holds,
        or the guard alone decides the expected value and the property says nothing."""
        extra = dict(self.literals)
        v, widths = self.values, self.scope.widths
        for c in self.counters:
            seen = sorted(set(v[c]))
            for lo in seen:
                for hi in seen:
                    if lo <= hi <= lo + 64:
                        inside = _mask(lo <= x <= hi for x in v[c]) << 1
                        # A range every sample falls in says nothing.
                        if inside & allowed and self.everything & ~inside:
                            w = widths[c]
                            text = (f"{c} == {w}'d{lo}" if lo == hi
                                    else f"{c} >= {w}'d{lo} && {c} <= {w}'d{hi}")
                            extra[text] = inside
        everything = self.everything
        chosen = _guards(extra, allowed & everything, everything)[:2]
        # The weakest guard may let in states that ordinary runs never reach but the
        # solver may start from; also offer every condition that all these samples share.
        shared = [t for t, w in extra.items() if allowed & everything & ~w == 0]
        tightest: dict[str, str] = {}
        for t in shared:
            name = t.split()[0]
            if name in self.counters and (
                    name not in tightest
                    or extra[t].bit_count() < extra[tightest[name]].bit_count()):
                tightest[name] = t
        shared = sorted(t for t in shared if t.split()[0] not in self.counters
                        or tightest[t.split()[0]] == t)
        if chosen and shared:
            where = everything
            for t in shared:
                where &= extra[t]
            chosen.append((" && ".join(shared), where))
        for guard, where in chosen:
            if varies is not None:
                column = self.values[varies]
                if len({column[i] for i in range(self.size) if where >> i & 1}) < 2:
                    continue
            name = (f"step_{self.family.name}_{self.scope.module}_{kind}_"
                    f"{self.start + len(self.found)}")
            self.found.append((Property(name, self.clause, self.scope.module,
                                        f"{self.awake}$past({guard})", expect),
                               where.bit_count()))


__all__ = ["FAMILIES", "clause_for", "guesses", "scopes_for"]
