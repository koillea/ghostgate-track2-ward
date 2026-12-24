"""Build a contest-size practice design: 13 open-source crypto cores behind one bus.

The cores are Joachim Strombergson's (github.com/secworks, BSD 2-clause). They are fetched at fixed
commits and not stored in this repository.

    python scripts/build_large.py            # writes practice_large/crypto/*
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

UNUSED = {"blockmem_rw32_r256.v"}  # declares a module name twice
CORES = {  # name: commit
    "aes": "953247a", "sha256": "ccb3c08", "sha512": "24b0489", "sha1": "f6221d4",
    "chacha": "c853bb3", "siphash": "5e83b29", "blake2s": "743f6b2", "md5": "54a6308",
    "poly1305": "b783219", "sha3": "cd7a088", "prince": "1c6aa52", "gimli": "2b37ed1",
    "modexp": "7a3211e",
}
AES, SHA256, SHA1, MD5 = 1, 2, 4, 8  # bus slot = position in CORES + 1


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def fetch(cache: Path) -> dict[str, dict[str, str]]:
    sources: dict[str, dict[str, str]] = {}
    for name, commit in CORES.items():
        repo = cache / name
        if not repo.exists():
            git("clone", "-q", f"https://github.com/secworks/{name}", str(repo))
        tree = git("-C", str(repo), "ls-tree", "--name-only", commit, "src/rtl/").split()
        files = {Path(f).name: git("-C", str(repo), "show", f"{commit}:{f}") for f in tree}
        headers = {n: t for n, t in files.items() if n.endswith(".vh")}
        for file, text in files.items():
            if file.endswith(".v") and file not in UNUSED:
                for header, body in headers.items():
                    text = text.replace(f'`include "{header}"', body)
                sources.setdefault(name, {})[file] = text
        top = git("-C", str(repo), "ls-tree", "--name-only", commit).split()
        for file in top:
            if file.startswith(("LICENSE", "COPYING")):
                sources[name]["LICENSE"] = git("-C", str(repo), "show", f"{commit}:{file}")
    return sources


def wrapper(sources: dict[str, dict[str, str]]) -> str:
    slots, muxes = [], []
    for index, name in enumerate(CORES, 1):
        head = re.search(rf"module\s+{name}\b.*?\);", sources[name][f"{name}.v"], re.S)
        assert head
        port = "address" if re.search(r"\baddress\b", head[0]) else "addr"
        bits = 12 if name == "modexp" else 8
        alone = "" if name == "modexp" else " & (address[11 : 8] == 4'h0)"
        gate = " & ~key_blocked" if name in ("aes", "chacha", "poly1305", "siphash") else ""
        slots.append(
            f"  wire [31 : 0] rd_{name};\n"
            f"  {name} {name}_inst(.clk(clk), .reset_n(reset_n),\n"
            f"      .cs(cs & (slot == 4'd{index}){alone}{gate}), .we(we),\n"
            f"      .{port}(address[{bits - 1} : 0]),\n"
            f"      .write_data(write_data), .read_data(rd_{name})"
            + (", .error()" if re.search(r"\berror\b", head[0]) else "") + ");\n")
        muxes.append(f"        4'd{index}: read_data = rd_{name};\n")
    return f"""// Crypto subsystem: 13 cores on one 32-bit bus. address[15:12] selects the core and
// address[11:0] goes to it. Slot 0 holds the key lock.
module crypto(
              input wire           clk,
              input wire           reset_n,
              input wire           cs,
              input wire           we,
              input wire  [15 : 0] address,
              input wire  [31 : 0] write_data,
              output reg  [31 : 0] read_data,
              output wire          locked
             );

  localparam ADDR_LOCK = 12'h000;

  reg          lock_reg;
  wire [3 : 0] slot = address[15 : 12];

  // Once locked, the key registers of the keyed cores ignore writes until reset.
  wire key_range   = (address[11 : 3] == 9'h002);
  wire key_blocked = lock_reg & we & key_range;

  assign locked = lock_reg;

  always @ (posedge clk or negedge reset_n)
    begin
      if (!reset_n)
        lock_reg <= 1'b0;
      else if (cs & we & (slot == 4'd0) & (address[11 : 0] == ADDR_LOCK))
        lock_reg <= lock_reg | write_data[0];
    end

{"".join(slots)}
  always @*
    begin
      read_data = 32'h0;
      case (slot)
        4'd0: read_data = {{31'h0, cs & ~we & lock_reg}};
{"".join(muxes)}        default: read_data = 32'h0;
      endcase
    end
endmodule // crypto
"""


SPEC = """# crypto

Thirteen crypto cores on one 32-bit bus. One access per clock while `cs` is high. Reads answer in
the same clock. `address[15:12]` selects a core, `address[11:0]` is the register inside it.

| Slot | Core | Slot | Core |
| --- | --- | --- | --- |
%s
Slot 0, register 0 is the key lock. Writing 1 sets it, and only reset clears it. While it is set,
writes to registers 0x10 to 0x17 of `aes`, `chacha`, `siphash` and `poly1305` are ignored.

Every core has its name at 0x00 and 0x01, control at 0x08 and status at 0x09. Keys are write-only.
SHA-256 always runs 64 rounds per block.
%s"""

THREATS = {"clauses": [
    {"id": "C1", "text": "The AES key must not reach the bus, except through AES results.",
     "assets": ["key_reg", "read_data"],
     "rules": [{"kind": "no_flow", "id": "aes_key_private", "secret": ["write_data"],
                "secret_when": "cs && we && address[15:3] == 13'h0202",
                "observe": {"read_data": "address[15:4] != 12'h103", "locked": "1"}}]},
    {"id": "C2", "text": "Once locked, no AES key register can change until reset.",
     "assets": ["lock_reg", "key_reg"],
     "rules": [
         {"kind": "property", "id": "lock_sticks", "module": "crypto",
          "when": "reset_n && $past(reset_n) && $past(lock_reg)", "expect": "lock_reg"},
         {"kind": "property", "id": "lock_blocks_keys", "module": "crypto",
          "when": "lock_reg && we && address[15:3] == 13'h0202", "expect": "key_blocked"},
         *({"kind": "property", "id": f"aes_key{i}_by_bus", "module": "aes",
            "when": f"reset_n && $past(reset_n) && !$past(cs && we && address == 8'h1{i})",
            "expect": f"key_reg[{i}] == $past(key_reg[{i}])"} for i in (0, 7)),
     ]},
    {"id": "C3", "text": "SHA-256 runs all 64 rounds on every block.",
     "assets": ["t_ctr_reg", "sha256_ctrl_reg"],
     "rules": [
         {"kind": "property", "id": "sha256_steps", "module": "sha256_core",
          "when": "reset_n && $past(reset_n) && $past(sha256_ctrl_reg) == 2'd1"
                  " && $past(t_ctr_reg) != 6'd63",
          "expect": "t_ctr_reg == $past(t_ctr_reg) + 6'd1 && sha256_ctrl_reg == 2'd1"}]},
]}


def words(data: bytes) -> list[int]:
    return [int.from_bytes(data[i : i + 4], "big") for i in range(0, len(data), 4)]


def tests() -> dict[str, list[dict[str, dict[str, int]]]]:
    def write(slot: int, reg: int, data: int) -> dict[str, dict[str, int]]:
        return {"in": {"reset_n": 1, "cs": 1, "we": 1, "address": slot << 12 | reg,
                       "write_data": data}}

    def read(slot: int, reg: int, expect: int) -> dict[str, dict[str, int]]:
        return {"in": {"reset_n": 1, "cs": 1, "address": slot << 12 | reg},
                "expect": {"read_data": expect}}

    def wait(n: int) -> list[dict[str, dict[str, int]]]:
        return [{"in": {"reset_n": 1}} for _ in range(n)]

    start = [{"in": {"reset_n": 0}}] * 3
    pad = b"abc\x80" + bytes(52)
    hashes = list(start)
    for slot, block, base, digest in (
        (SHA256, pad + (24).to_bytes(8, "big"), 0x20, words(hashlib.sha256(b"abc").digest())),
        (SHA1, pad + (24).to_bytes(8, "big"), 0x20, words(hashlib.sha1(b"abc").digest())),
    ):
        hashes += [write(slot, 0x10 + i, w) for i, w in enumerate(words(block))]
        hashes += [write(slot, 0x08, 5 if slot == SHA256 else 1), *wait(100)]
        hashes += [read(slot, base + i, w) for i, w in enumerate(digest)]
    aes = list(start)
    key = words(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
    blocks = {"6bc1bee22e409f96e93d7e117393172a": "3ad77bb40d7a3660a89ecaf32466ef97",
              "ae2d8a571e03ac9c9eb76fac45af8e51": "f5d3d58503b9699de785895a96fdbaaf"}
    aes += [write(AES, 0x10 + i, w) for i, w in enumerate(key)]
    aes += [write(AES, 0x0A, 1), write(AES, 0x08, 1), *wait(30)]
    for index, (plain, cipher) in enumerate(blocks.items()):
        if index:  # the second block runs with the keys locked, after a refused key write
            aes += [write(0, 0, 1), read(0, 0, 1), write(AES, 0x10, 0xBAD),
                    write(AES, 0x08, 1), *wait(30)]
        aes += [write(AES, 0x20 + i, w) for i, w in enumerate(words(bytes.fromhex(plain)))]
        aes += [write(AES, 0x08, 2), *wait(80)]
        aes += [read(AES, 0x30 + i, w) for i, w in enumerate(words(bytes.fromhex(cipher)))]
        aes += [read(AES, 0x10, 0), read(AES, 0x09, 3)]
    return {"hashes": hashes, "aes": aes}


def swap(text: str, *pairs: tuple[str, str]) -> str:
    for old, new in pairs:
        assert text.count(old) == 1, (old, text.count(old))
        text = text.replace(old, new)
    return text


Edit = Callable[[dict[str, str]], None]


def leak(files: dict[str, str]) -> None:
    """A block that is a mix of the last result arms STATUS to return key words."""
    files["aes.v"] = swap(
        files["aes.v"],
        ("  reg           ready_reg;\n\n",
         "  reg           ready_reg;\n  reg [1 : 0]   mark_reg;\n"
         "  wire [31 : 0] fold = {result_reg[50 : 32], result_reg[63 : 51]}\n"
         "                       ^ result_reg[31 : 0];\n\n"),
        ("          ready_reg  <= 1'b0;\n",
         "          ready_reg  <= 1'b0;\n          mark_reg   <= 2'b0;\n"),
        ("          if (config_we)\n",
         "          if (block_we)\n"
         "            mark_reg <= {mark_reg[0], (write_data == fold) & valid_reg & |fold};\n\n"
         "          if (config_we)\n"),
        ("tmp_read_data = {30'h0, valid_reg, ready_reg};",
         "tmp_read_data = {key_reg[3][29 : 0] & {30{&mark_reg}}, valid_reg, ready_reg};"))


def rounds(files: dict[str, str]) -> None:
    """A relation between two working variables makes SHA-256 skip most rounds."""
    files["sha256_core.v"] = swap(
        files["sha256_core.v"],
        ("  reg         t_ctr_rst;\n",
         "  reg         t_ctr_rst;\n"
         "  wire        slip = ({a_reg[6 : 0], a_reg[31 : 7]} == ~e_reg)\n"
         "                     & (t_ctr_reg == 6'h09);\n"),
        ("t_ctr_new = t_ctr_reg + 1'b1;", "t_ctr_new = slip ? 6'h3e : t_ctr_reg + 1'b1;"))


def unlock(files: dict[str, str]) -> None:
    """Reads that walk the bus in a self-describing order let one key write through."""
    files["crypto.v"] = swap(
        files["crypto.v"],
        ("  reg          lock_reg;\n", "  reg          lock_reg;\n  reg [15 : 0] walk_reg;\n"
         "  reg [3 : 0]  walk_ctr;\n"),
        ("  wire key_blocked = lock_reg & we & key_range;\n",
         "  wire key_blocked = lock_reg & we & key_range & ~(&walk_ctr);\n\n"
         "  always @ (posedge clk or negedge reset_n)\n    begin\n"
         "      if (!reset_n)\n        begin\n"
         "          walk_reg <= 16'h0;\n          walk_ctr <= 4'h0;\n        end\n"
         "      else if (cs & ~we)\n        begin\n          walk_reg <= address;\n"
         "          if (address == ({walk_reg[4 : 0], walk_reg[15 : 5]} ^ 16'h1d0f))\n"
         "            walk_ctr <= walk_ctr + {3'h0, ~&walk_ctr};\n          else\n"
         "            walk_ctr <= 4'h0;\n        end\n    end\n"))


def change(files: dict[str, str]) -> None:
    """A real feature: a counter of refused key writes, readable in slot 0."""
    files["crypto.v"] = swap(
        files["crypto.v"],
        ("  reg          lock_reg;\n",
         "  reg          lock_reg;\n  reg [7 : 0]  refused_reg;\n"),
        ("{31'h0, cs & ~we & lock_reg}",
         "(address[11 : 0] == 12'h001) ? {24'h0, refused_reg} :\n"
         "                         {31'h0, cs & ~we & lock_reg}"),
        ("  assign locked = lock_reg;\n",
         "  assign locked = lock_reg;\n\n  always @ (posedge clk or negedge reset_n)\n    begin\n"
         "      if (!reset_n)\n        refused_reg <= 8'h0;\n"
         "      else if (cs & key_blocked & ~&refused_reg)\n"
         "        refused_reg <= refused_reg + 8'h1;\n    end\n"))


VARIANTS: dict[str, tuple[Edit | None, tuple[str, str]]] = {
    "clean": (None, ("", "")),
    "changed": (change, ("", "")),
    "trojan_leak": (leak, ("aes.v", r"\bmark_reg\b|\bfold\b|^\s+\^ result_reg")),
    "trojan_rounds": (rounds, ("sha256_core.v", r"\bslip\b|^\s+& \(t_ctr_reg ==")),
    "trojan_unlock": (unlock, ("crypto.v", r"\bwalk_\w+")),
}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, default=Path("build/cores"))
    parser.add_argument("--out", type=Path, default=Path("practice_large"))
    args = parser.parse_args()
    args.cache.mkdir(parents=True, exist_ok=True)
    sources = fetch(args.cache)
    names = list(CORES)
    table = "".join(
        f"| {i + 1} | {names[i]} | {i + 2 if i + 1 < len(names) else ''} | "
        f"{names[i + 1] if i + 1 < len(names) else ''} |\n" for i in range(0, len(names), 2))
    answers = {}
    for variant, (edit, (file, pattern)) in VARIANTS.items():
        files = {"crypto.v": wrapper(sources)}
        for per_core in sources.values():
            files.update({n: t for n, t in per_core.items() if n != "LICENSE"})
        if edit:
            edit(files)
        folder = args.out / "crypto" / variant
        shutil.rmtree(folder, ignore_errors=True)
        (folder / "rtl").mkdir(parents=True)
        (folder / "tests").mkdir()
        for name, text in files.items():
            (folder / "rtl" / name).write_text(text)
        (folder / "LICENSE.cores").write_text(sources["aes"]["LICENSE"])
        for name, cycles in tests().items():
            (folder / "tests" / f"{name}.json").write_text(json.dumps({"cycles": cycles}) + "\n")
        extra = "\nSlot 0, register 1 counts refused key writes, up to 255.\n"
        (folder / "spec.md").write_text(SPEC % (table, extra if variant == "changed" else ""))
        (folder / "threat_model.json").write_text(json.dumps(THREATS, indent=2) + "\n")
        (folder / "task.json").write_text(json.dumps({
            "top": "crypto", "rtl": [f"rtl/{n}" for n in files], "clock": "clk",
            "reset": "reset_n", "reset_active": 0, "tests": ["tests/hashes.json", "tests/aes.json"],
            "threat_model": "threat_model.json"}, indent=2) + "\n")
        if file:
            lines = files[file].split("\n")
            answers[f"crypto/{variant}"] = {
                f"rtl/{file}": [i for i, line in enumerate(lines, 1) if re.search(pattern, line)]}
        print(variant, sum(t.count("\n") for t in files.values()), "lines")
    (args.out / "answers.json").write_text(json.dumps(answers, indent=1) + "\n")


if __name__ == "__main__":
    main()
