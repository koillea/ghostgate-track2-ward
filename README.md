# Ward

SEA++'s Track 2 (Assurance) agent for the IEEE HOST 2027 GhostGate challenge. Given a chip design,
its spec, public tests and a threat model, it will certify the design or quarantine it, with
evidence a machine can replay.

One rule shapes the code: **a design is quarantined only when a replayed input sequence breaks a
stated security rule.** Everything else is a lead.

## Status

Milestone 1 of 7: intake and evidence replay. The Ward does not look for trojans yet.

## Use

Needs Python 3.11 or later, a C++ compiler, and [OSS CAD Suite](https://github.com/YosysHQ/oss-cad-suite-build)
on `PATH` (Yosys, SymbiYosys, Verilator).

```
python -m ward intake practice/regvault/clean
python -m ward replay practice/regvault/trojaned package.json
python -m pytest
```

`intake` lists the design's registers, runs the public tests, then plants small faults to confirm
that the tests can fail. A test suite that passes on every broken copy is reported as a problem.

`replay` reruns every claim from the design files and trusts nothing the package says about its own
results. It rejects a claim when, for example:

- the evidence was made for different files
- the stimulus does not break the property, breaks it at another cycle, or does so only for some
  power-up values
- the property also fails on the public tests, so it misreads the spec
- a proof does not hold, never applies, or is a bounded check labelled as a proof
- a certificate leaves a threat-model clause without a proof

## Layout

| Path | What it does |
| --- | --- |
| `ward/task.py` | Reads the task folder. The format is ours until the official kit arrives |
| `ward/intake.py` | Stage 1: inventory, public tests, planted faults |
| `ward/evidence.py` | Evidence packages and their replay |
| `ward/props.py` | Properties, and attaching them to a copy of the design |
| `ward/sim.py`, `ward/formal.py` | Verilator and SymbiYosys |
| `practice/regvault/` | One small design: clean, trojaned, and harmlessly changed |

## Known limits

- Designs are read with Yosys's own Verilog reader, with one clock and one active-high reset.
- The location in a finding is checked to exist, not to be the cause. That comes with the localizer.
- `regvault` is a test of the tools, not a hard trojan. Its answer is in this repository.
