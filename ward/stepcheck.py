"""Step properties from the reference ciphers: each clock, a cipher core's state and key
registers either hold, load, or take exactly one standard round.

Mined properties (ward/mine.py) describe what a design does, so a fault that the design
carries everywhere is part of what they describe. These compare with the standard
instead. The registers are found by watching ordinary runs: a pair of registers whose
next value is one reference round of the current one, under conditions that the runs
show. The solver then proves each guess, as for mined properties; a guess that does
not hold is dropped, never taken as a finding.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ward.ciphers import _PERM, _SBOX, _rol
from ward.design import Design, Scope
from ward.mine import SUPPORT, Samples, _guards, _literals, _mask
from ward.props import Property
from ward.task import Task

M64, M80 = (1 << 64) - 1, (1 << 80) - 1
COUNTER = 8  # widest register taken for a round counter


def _present_round(s: int, k: int) -> int:
    t = s ^ (k >> 16)
    t = sum(_SBOX[(t >> (4 * i)) & 0xF] << (4 * i) for i in range(16))
    return sum(((t >> i) & 1) << _PERM[i] for i in range(64))


def _present_key(k: int, r: int) -> int:
    k = _rol(k, 61, 80)
    k = (_SBOX[k >> 76] << 76) | (k & ((1 << 76) - 1))
    return k ^ ((r & 31) << 15)


@dataclass(frozen=True)
class Family:
    name: str
    state: int  # register widths
    key: int
    rounds: range  # round numbers the key step takes
    round: Callable[[int, int], int]
    key_step: Callable[[int, int], int]
    final: Callable[[int, int], int]


FAMILIES = (
    Family("present", 64, 80, range(1, 32), _present_round, _present_key,
           lambda s, k: s ^ (k >> 16)),
)


def clause_for(task: Task) -> str | None:
    """The clause a step property serves: that results match the standard, else the first."""
    from ward.reference import equivalence_rules  # noqa: PLC0415 - avoids an import cycle

    named = equivalence_rules(task)
    if named:
        return named[0][1]
    return task.clauses[0].id if task.clauses else None


def scopes_for(design: Design) -> list[Scope]:
    """Modules used once that hold registers as wide as some cipher's state and key."""
    found = []
    for scope in design.scopes:
        widths = {scope.widths.get(r) for r in scope.registers}
        if any(f.state in widths and f.key in widths for f in FAMILIES):
            found.append(scope)
    return found


def guesses(task: Task, design: Design, scope: Scope, samples: Samples,
            clause: str) -> list[tuple[Property, int]]:
    found: list[tuple[Property, int]] = []
    for family in FAMILIES:
        found += _family(task, design, scope, samples, clause, family, len(found))
    return found


def _family(task: Task, design: Design, scope: Scope, samples: Samples, clause: str,
            family: Family, start: int) -> list[tuple[Property, int]]:
    regs = sorted(r for r in scope.registers if r in scope.widths)
    states = [r for r in regs if scope.widths[r] == family.state]
    keys = [r for r in regs if scope.widths[r] == family.key]
    counters = [r for r in regs if 1 < scope.widths[r] <= COUNTER]
    values, follows = samples.values, samples.follows
    size = len(follows)
    everything = _mask(iter(follows))
    awake = ""
    if design.instant_reset and task.reset in scope.widths:
        awake = f"!({task.in_reset()}) && "
        everything &= _mask(v != task.reset_active for v in values[task.reset])
    literals = {t: w << 1 for t, w in _literals(scope, samples, task.clock).items()}
    found: list[tuple[Property, int]] = []

    def add(kind: str, allowed: int, expect: str) -> None:
        extra = dict(literals)
        for c in counters:
            past = values[c]
            for lo in sorted(set(past)):
                for hi in sorted(set(past)):
                    if lo <= hi <= lo + 64:
                        inside = _mask(lo <= v <= hi for v in past) << 1
                        w = scope.widths[c]
                        text = (f"{c} == {w}'d{lo}" if lo == hi
                                else f"{c} >= {w}'d{lo} && {c} <= {w}'d{hi}")
                        if inside & allowed:
                            extra[text] = inside
        chosen = _guards(extra, allowed & everything, everything)[:2]
        # The weakest guard may let in states that ordinary runs never reach but the
        # solver may start from; also offer every condition that all these samples share.
        shared = [t for t, w in extra.items() if allowed & everything & ~w == 0]
        tightest: dict[str, str] = {}
        for t in shared:
            name = t.split()[0]
            if name in counters and (name not in tightest
                                     or extra[t].bit_count() < extra[tightest[name]].bit_count()):
                tightest[name] = t
        shared = sorted(t for t in shared if t.split()[0] not in counters
                        or tightest[t.split()[0]] == t)
        if chosen and shared:
            where = everything
            for t in shared:
                where &= extra[t]
            chosen.append((" && ".join(shared), where))
        for guard, where in chosen:
            name = f"step_{family.name}_{scope.module}_{kind}_{start + len(found)}"
            found.append((Property(name, clause, scope.module, f"{awake}$past({guard})",
                                   expect), where.bit_count()))

    for s in states:
        for k in keys:
            sv, kv = values[s], values[k]
            rounds = [i for i in range(1, size)
                      if follows[i] and sv[i] == family.round(sv[i - 1], kv[i - 1])
                      and sv[i] != sv[i - 1]]
            if len(rounds) < SUPPORT:
                continue
            # The key step takes the round number; some counter must say which.
            step = None
            for c in counters:
                cv = values[c]
                offsets = {r - cv[i - 1] for i in rounds for r in family.rounds
                           if kv[i] == family.key_step(kv[i - 1], r)}
                for off in sorted(offsets, key=abs):
                    hits = [i for i in rounds
                            if kv[i] == family.key_step(kv[i - 1], cv[i - 1] + off)]
                    if len(hits) >= len(rounds) * 0.9:
                        step = (c, off, hits)
                        break
                if step:
                    break
            if step:
                c, off, hits = step
                bump = f" + 5'd{off}" if off > 0 else (f" - 5'd{-off}" if off else "")
                # Two properties, not one: each is a smaller problem for the solver.
                hit = _mask(i in set(hits) for i in range(size))
                add("round", hit, f"{s} == ward_{family.name}_round($past({s}), $past({k}))")
                add("schedule", hit,
                    f"{k} == ward_{family.name}_key($past({k}), $past({c}[4:0]){bump})")
                top = (1 << scope.widths[c]) - 1
                cv = values[c]
                add("count", _mask(i > 0 and i in set(hits) and cv[i] == (cv[i - 1] + 1) & top
                                   for i in range(size)),
                    f"{c} == $past({c}) + {scope.widths[c]}'d1")
            else:
                add("round", _mask(i in set(rounds) for i in range(size)),
                    f"{s} == ward_{family.name}_round($past({s}), $past({k}))")
            add("hold", _mask(i > 0 and sv[i] == sv[i - 1] and kv[i] == kv[i - 1]
                              for i in range(size)),
                f"{s} == $past({s}) && {k} == $past({k})")
            sources = [n for n in sorted(scope.inputs) if scope.widths.get(n) == family.state]
            keyed = [n for n in sorted(scope.inputs) if scope.widths.get(n) == family.key]
            for din in sources:
                for kin in keyed:
                    loads = _mask(i > 0 and sv[i] == values[din][i - 1] and sv[i] != sv[i - 1]
                                  and kv[i] == values[kin][i - 1] for i in range(size))
                    if loads.bit_count() >= 2:
                        add("load", loads, f"{s} == $past({din}) && {k} == $past({kin})")
            outs = [n for n in sorted(scope.registers | scope.outputs)
                    if scope.widths.get(n) == family.state and n not in (s,)]
            for out in outs:
                ov = values[out]
                final = _mask(i > 0 and ov[i] != ov[i - 1]
                              and ov[i] == family.final(sv[i - 1], kv[i - 1]) for i in range(size))
                if final.bit_count() >= 2:
                    add("final", final,
                        f"{out} == ward_{family.name}_final($past({s}), $past({k}))")
                    add("keep", _mask(i > 0 and ov[i] == ov[i - 1] for i in range(size)),
                        f"{out} == $past({out})")
    return found


__all__ = ["FAMILIES", "clause_for", "guesses", "scopes_for", "M64", "M80"]
