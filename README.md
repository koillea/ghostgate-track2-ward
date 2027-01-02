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
python -m ward.library generate gen --count 24      # benchmark designs planted from the catalog
python -m ward.library bench gen --cores 14 --memory-gb 16 --minutes 10
python -m ward.library query "SELECT id, depth FROM triggers"
python -m pytest
```

`python -m ward run` gives a task 40 minutes by default (six tasks in a four-hour round); pass
`--minutes` to change it.

## Safety net

A Ward that overruns, or keeps asking a model, scores nothing, so one budget governs the run:

- Searching stops early enough to leave a reserve (12% of the run, 1 to 15 minutes) for packing
  and replaying evidence. Every tool's timeout is cut to the time left; long loops inside the Ward
  check the clock; evidence replay runs at most three rounds and then keeps only replayed claims.
- The model is asked only within a token and call allowance (`--tokens`), never with the same
  question twice, never with a file too big to send, and with a cap on each answer.
- A watchdog stops every tool and exits shortly after the deadline. A provisional verdict is on
  disk from the start and after the rule checks, so a stopped run still leaves an answer.
- The report's `cost.cut_short` says which stages ran out of time.

## Several trojans

A design may hold more than one trojan, and two may break the same rule. After a rule breaks and
its causes are found, those cells are held at their ordinary values, as if that trojan were gone,
and the rule is checked again (up to three more times). Each trojan gets its own witness and
location; `trojans_found` counts them. The report's `structure` lists nesting depth, modules used
more than once, and copies side by side (as in duplicated, fault-checked cipher rounds).

## Trojan classes it looks for

| Trigger | How it is reached |
| --- | --- |
| Always on | Every rule on the public tests and random runs |
| Rare value or combination | The same writes between passes; explore wakes conditions that never change in ordinary runs; the solver searches each rule; wide constants are written into each field (reference check) |
| Knock (sequence of writes or reads) | Solver search from reset and from states ordinary runs reach; each constant the design compares against, alone and in runs of 2 or 3, written between two passes of the public test (a trigger if two other values change nothing); in a netlist, the values the solver wrote to wake a dormant gate; pairs of bus reads (address ports up to 5 bits) |
| Operation counter | The public test repeated without reset (up to 2 million cycles); back-to-back runs against the reference |
| Timer (cycle counter) | Long runs of up to 8 million cycles with every unsettled rule watching and every address read |

| Payload | What catches it |
| --- | --- |
| Key or data leak | No-flow rules on two copies; result reads checked for the key word itself |
| Corrupted output | A golden model, the reference ciphers, or a repeated public test |
| Denial of service | Repeated public tests (finished and results must keep matching), the pass on new data after inserted writes, the reference check |
| Function change | Stated properties, a golden model, the reference ciphers |

The pass after the inserted writes runs twice: on the test's own data (compared with its
expected answers) and on new data (compared with the same data after two other values were
written). The second catches payloads that only freeze or repeat a result.

Gate netlists (Yosys `write_verilog` output) are read like RTL; locations then point at gate lines.
Each run also writes `formal/`: a copy of the design with every proven property as an
immediate assertion inside its own module, an assumption that the run starts in reset,
`ward.sby` (one SymbiYosys task per property: `sby -f ward.sby` proves all, `sby -f ward.sby
<id>` one), and each proof's log in `runs/` (`status.json` says which passed and how many
planted faults each property caught). Open-source Yosys reads this form; it does not read
concurrent SVA or `bind`.

Step properties (`ward/stepcheck.py`) compare a cipher core with the standard one clock at a
time. From ordinary runs and runs that finish whole operations, the Ward finds registers whose
next value is a reference step of their current values (PRESENT-80, Speck 64/128, LEA-128 and
Trivium rounds, key schedules and results), the counter that numbers the key schedule, word
moves, and when the core loads and holds; the Verilog reference steps (`ward/svref.py`) come
from the cipher papers, not the design. Properties mined from the design describe a fault the
design carries everywhere; these break on it. A one-clock property is proven cheaply: no run
from any start state breaks it within a few clocks. A proof whose property applies deeper than
the replay's solver reaches carries a recorded run that shows where it applies, and replay
re-simulates it. Fault scoring drops any property that fires on the design as it is.
In a module that holds other cores, glue properties say which signal feeds each core input,
which core result each register takes, and which results are the XOR of two registers (for
example, the output is the last layer XOR the keystream). Guesses are proven strongest first, so
the time limit never skips a whole core.
On the deep nested practice design (LEA key derivation, PRESENT and Speck layers, Trivium mask)
the kept properties catch 42 of 52 planted faults that change an output, against 15 before
reference and glue properties; on its trojaned twin, 32 of 47.
Each run writes `assertions.sv`: every rule as a concurrent SVA assertion in a checker module
bound to its module (`bind host ward_sva_host ...`), and each secret rule as the two-copy wrapper
the Ward checks, with its assertion inside. The report's `coverage` says, per class, how far
each check went. A long witness is folded: `{"repeat": n, "cycles": [...]}` in a stimulus means
those cycles n times over.

## Reference ciphers (no golden model needed)

When the spec states its function as a formula over standard ciphers, such as
`ct = Speck64/128_enc(PRESENT-80_enc(pt, kP), kS) XOR Trivium_keystream(kT, iv)[63:0]`, with a bus
map saying where each value lives, a stated "matches the reference" (`equivalence`) rule becomes
checkable. `ward/ciphers.py` holds local models of PRESENT-80, Speck 64/128, LEA-128 and Trivium,
each tested against its official vectors. `ward/reference.py` reads the formula (nested key
schedules and nested data paths alike), finds how the design packs bits and words by matching its
results on random runs, then checks the runs a trojan hides from: every wide constant the design
compares against, written into each field of its width, and several encryptions back to back when
the spec promises that repeated runs give the same result. A differing result is a `mismatch`
claim; replay recomputes the expected value from the spec and the models alone. If no packing
reproduces the design's results, nothing is claimed and the rule is reported as not checked.

## Trojan catalog and benchmarks (offline)

`ward/library_data/catalog.json` lists trigger types (combinational, sequential knocks, time bombs,
internal-state, read-only, always-on, inside the cipher core), payload types (leaks through unused
registers, status and result registers, functional changes, denial of service, round tampering),
harmless decoys, the team's scored cases and the sources each type comes from. `python -m
ward.library` loads it into SQLite for queries, and plants it into a host SoC with two nested,
hardened SPN ciphers and a MAC: one to three trojans per design, or a decoy, with a golden model
in some. Every planted trojan is checked to stay quiet on the public test, and the answers are
written apart from the cases. `bench` runs the Ward under a machine limit and estimates the
contest score: detection and localization 40 (a false quarantine scores 0), proof value 30
(approximated by planted faults caught), evidence 15, cost 15 (approximated by time used). The
generated designs are small, so their times are lower than contest designs will need.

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
| `ward/budget.py` | The run's time and token budget, and the watchdog |
| `ward/library.py`, `ward/library_data/` | Offline trojan catalog, planted benchmarks, score estimate |
| `ward/ciphers.py`, `ward/reference.py` | Reference cipher models, and checking results against a spec's formula |
| `ward/drift.py` | Public tests repeated without reset, and with values written between passes |
| `ward/sva.py` | The rules as SystemVerilog assertions (`assertions.sv`) |
| `ward/stepcheck.py`, `ward/svref.py` | Step properties against reference cipher rounds |
| `ward/export.py` | `formal/`: proven properties as in-module asserts, a SymbiYosys job and its proof log |

## Known limits

- Without a checkable rule there is no quarantine, only a report of unusual behavior. The
  exceptions are a public test whose answers change when repeated or after writing a value the
  design compares against; those count as breaks of the tests' stated behavior.
- A trigger on a value the design computes (not a constant in its source), combined with a
  payload that only corrupts output, needs a golden model or a reference cipher.
- In a gate netlist, locations are gate lines and can be broad.
- The reference check knows four ciphers (no AES or SHA-256 models yet), reads only bus-mapped
  blocks with a start bit and a done flag, and finds trigger values only where the design compares
  against a wide constant it states in the source; a computed trigger value would need the solver.
  Back-to-back runs are checked up to 8 in a row.
- Designs are read with Yosys's own Verilog reader, with one clock and one reset, and the
  clock must have the same name in every module.
- Properties are simple clocked assertions, because open-source Yosys does not accept full SVA.
- Mining covers modules that are used once, and at most 6 of them.
- Memories over 2,048 bits are cut out for proofs. That can hide a proof, never fake one.
- Proofs that a secret stays private are replayed with the Ward's own method, not SymbiYosys.
- Ordinary runs come from the public tests and random inputs. In a large design they leave most
  conditions unvisited, so "never changed" is a weak lead there.
