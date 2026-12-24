# Ward

SEA++'s Track 2 (Assurance) agent for the IEEE HOST 2027 GhostGate challenge. Given a chip design,
its spec, public tests and a threat model, it will certify the design or quarantine it, with
evidence a machine can replay.

One rule shapes the code: **a design is quarantined only when a replayed input sequence breaks a
stated security rule.** Everything else is a lead.

## Status

The full loop runs unattended on 13 small practice designs and 5 versions of a 17,800-line one. It
has not met the official kit, a gate-level netlist, or a real language model yet.

| Practice design | What is in it |
| --- | --- |
| `regvault` | Key register block: clean, harmlessly changed, 1 trojan |
| `spn` | Block cipher: clean, harmlessly changed, 2 trojans |
| `guard` | Debug access guard: clean, harmlessly changed, 2 trojans |
| `chip` | Three modules in three files: clean, 1 trojan in the wiring |
| `crypto` | 13 open-source crypto cores on one bus: clean, harmlessly changed, 3 trojans |

`crypto` is built from the cores' own repositories (Joachim Strömbergson's, BSD licensed) rather
than stored here: run `python scripts/build_large.py`.

These trojans were written alongside the Ward, so scores on them say that it works, not how it will
do against trojans it has never seen. Answers are in `answers.json` next to the designs; only
`ward/bench.py` reads them.

## Use

Needs Python 3.11 or later, a C++ compiler, and [OSS CAD Suite](https://github.com/YosysHQ/oss-cad-suite-build)
on `PATH` (Yosys, SymbiYosys, Verilator), and `pip install numpy python-sat`. The large design needs
about 5 GB of memory.

```
python -m ward run practice/spn/trojan_leak out     # writes out/package.json and out/report.json
python -m ward replay practice/spn/trojan_leak out/package.json
python -m ward intake practice/spn/clean
python -m ward.bench                                # every practice design, scored
python -m ward.bench --practice practice_large      # the large ones, after building them
python -m pytest
```

## How it decides

1. **Intake.** Run the public tests, then plant small faults to confirm that the tests can fail.
2. **Rules.** Take the checkable rules from the threat model, plus any a language model suggests. A
   rule is a property, or "this secret must not influence those outputs", which compares two runs
   that differ only in the secret.
3. **Hunt.** Try to break each rule with ordinary runs, then with solvers. A suggested rule that
   ordinary runs break is a misreading and is dropped.
4. **Mine.** Guess properties from ordinary runs and prove them. Guesses that the solver breaks show
   behavior that ordinary use never does. They are reported as unusual, never as a verdict.
5. **Locate.** Hold each one-bit condition at a fixed value. The ones that remove the violation, and
   change nothing in ordinary runs, are the cause.
6. **Score.** Keep the properties that catch planted faults.
7. **Judge.** Pack the evidence, replay all of it, and drop what fails.

## How it copes with size

- **Only the logic a rule depends on is solved.** In `crypto`, most rules need under 1,000 gates of
  half a million.
- **A secret is followed register by register** (`ward/flow.py`). The Ward finds the largest set of
  registers that provably hold the same value whatever the secret is. If the outputs depend on
  nothing else, that is a full proof. If they might, only the registers outside the set get a second
  copy for the solver to search.
- **The solver starts from states that ordinary runs reach** (`ward/hunt.py`), not only from reset.
  A trigger that listens only after an encryption has finished is then a few cycles away.
- **The solver can also keep a real run and choose only the data it carries** (`vary` in
  `ward/hunt.py`). A trigger that waits for one value of the hash state nine rounds in is out of reach
  of a plain search from reset (ABC gives up after about 15 cycles), but takes seconds once the run
  already loads the block and starts the hash.
- **Everything else is simulated on gates, 64 runs at a time** (`ward/gates.py`): locating the cause,
  scoring rules, spotting conditions that never change.

A violation found on gates counts only once Verilator shows it on the original source.

## Replay

Replay trusts nothing the package says about its own results. It rejects a claim when, for example,
the stimulus works only for some power-up values, the property also fails on the public tests, a proof
never applies, or a bounded check is labelled as a proof.

## Language model

Set `WARD_MODEL_URL`, `WARD_MODEL_NAME` and, if needed, `WARD_MODEL_KEY` for any gateway that speaks
the chat-completions format. Without them the Ward runs with no model. In the practice designs the
threat models come with checkable rules; in the contest, writing those from prose is the model's job.

## Layout

| Path | What it does |
| --- | --- |
| `ward/task.py` | Reads the task folder. The format is ours until the official kit arrives |
| `ward/loop.py` | The whole run, stage by stage |
| `ward/intake.py`, `ward/design.py` | Stage 1, and the design's inventory |
| `ward/rules.py`, `ward/props.py` | Rules, and attaching them to a copy of the design |
| `ward/stimulus.py`, `ward/sim.py`, `ward/formal.py` | Ordinary runs, Verilator, SymbiYosys |
| `ward/gates.py` | The design as gates: fast simulation, and ABC's solvers |
| `ward/flow.py`, `ward/hunt.py`, `ward/decide.py` | Following secrets, searching from real states, and settling a rule |
| `ward/mine.py`, `ward/model.py` | Where new rules come from |
| `ward/localize.py` | Holding conditions at a value, to find the cause |
| `ward/strength.py` | Scoring rules against planted faults |
| `ward/evidence.py` | Evidence packages and their replay |

## Known limits

- Without a checkable rule there is no quarantine, only a report of unusual behavior.
- Designs are read with Yosys's own Verilog reader, with one clock and one reset, and the
  clock must have the same name in every module.
- Properties are simple clocked assertions, because open-source Yosys does not accept full SVA.
- Mining covers modules that are used once, and at most 6 of them.
- Memories over 2,048 bits are cut out for proofs. That can hide a proof, never fake one.
- Proofs that a secret stays private are replayed with the Ward's own method, not SymbiYosys.
- Ordinary runs come from the public tests and random inputs. In a large design they leave most
  conditions unvisited, so "never changed" is a weak lead there.
