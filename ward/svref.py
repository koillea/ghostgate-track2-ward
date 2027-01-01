"""Reference cipher steps written in Verilog, for assertions that compare a design's
registers with the standard, one clock step at a time.

They come from the cipher papers, like ward/ciphers.py, never from the design, so a
fault in the design's own S-box, permutation or key schedule breaks them. Each function
name starts with `ward_` so that it cannot clash with the design's names.
"""

from __future__ import annotations

import re

_PRESENT_SBOX = "C56B90AD3EF84712"

PRESENT = "\n".join([
    "  function automatic [3:0] ward_present_sbox(input [3:0] x);",
    "    case (x)",
    *(f"      4'h{i:X}: ward_present_sbox = 4'h{v};" for i, v in enumerate(_PRESENT_SBOX)
      if i < 15),
    f"      default: ward_present_sbox = 4'h{_PRESENT_SBOX[15]};",
    "    endcase",
    "  endfunction",
    "  function automatic [63:0] ward_present_round(input [63:0] s, input [79:0] k);",
    "    reg [63:0] t; integer i;",
    "    begin",
    "      t = s ^ k[79:16];",
    "      for (i = 0; i < 16; i = i + 1) t[i*4 +: 4] = ward_present_sbox(t[i*4 +: 4]);",
    "      ward_present_round = 64'b0;",
    "      for (i = 0; i < 64; i = i + 1)",
    "        ward_present_round[(i == 63) ? 63 : (16 * i) % 63] = t[i];",
    "    end",
    "  endfunction",
    "  function automatic [79:0] ward_present_key(input [79:0] k, input [4:0] r);",
    "    reg [79:0] t;",
    "    begin",
    "      t = {k[18:0], k[79:19]};",
    "      t[79:76] = ward_present_sbox(t[79:76]);",
    "      t[19:15] = t[19:15] ^ r;",
    "      ward_present_key = t;",
    "    end",
    "  endfunction",
    "  function automatic [63:0] ward_present_final(input [63:0] s, input [79:0] k);",
    "    ward_present_final = s ^ k[79:16];",
    "  endfunction",
    "",
])

SPECK = "\n".join([
    "  function automatic [31:0] ward_speck_x(input [31:0] x, input [31:0] y, input [31:0] k);",
    "    ward_speck_x = ({x[7:0], x[31:8]} + y) ^ k;",
    "  endfunction",
    "  function automatic [31:0] ward_speck_y(input [31:0] y, input [31:0] x);",
    "    ward_speck_y = {y[28:0], y[31:29]} ^ x;",
    "  endfunction",
    "  function automatic [31:0] ward_speck_l(input [31:0] k, input [31:0] l0,",
    "                                         input [31:0] i);",
    "    ward_speck_l = (k + {l0[7:0], l0[31:8]}) ^ i;",
    "  endfunction",
    "  function automatic [31:0] ward_speck_key(input [31:0] k, input [31:0] l0,",
    "                                           input [31:0] i);",
    "    ward_speck_key = {k[28:0], k[31:29]} ^ ward_speck_l(k, l0, i);",
    "  endfunction",
    "",
])

LEA = "\n".join([
    "  function automatic [31:0] ward_lea_rol(input [31:0] a, input [4:0] n);",
    "    ward_lea_rol = (a << n) | (a >> (6'd32 - {1'b0, n}));",
    "  endfunction",
    *(f"  function automatic [31:0] ward_lea_x{n}(input [31:0] a, input [31:0] b, "
      f"input [31:0] ka, input [31:0] kb);\n"
      f"    ward_lea_x{n} = ward_lea_rol((a ^ ka) + (b ^ kb), 5'd{r});\n"
      "  endfunction" for n, r in ((0, 9), (1, 32 - 5), (2, 32 - 3))),
    "  function automatic [31:0] ward_lea_delta(input [1:0] i);",
    "    case (i)",
    "      2'd0: ward_lea_delta = 32'hC3EFE9DB; 2'd1: ward_lea_delta = 32'h44626B02;",
    "      2'd2: ward_lea_delta = 32'h79E27C8A; default: ward_lea_delta = 32'h78DF30EC;",
    "    endcase",
    "  endfunction",
    *(f"  function automatic [31:0] ward_lea_t{j}(input [31:0] t, input [31:0] i);\n"
      f"    ward_lea_t{j} = ward_lea_rol(t + ward_lea_rol(ward_lea_delta(i[1:0]), "
      f"i[4:0] + 5'd{j}), 5'd{s});\n"
      "  endfunction" for j, s in enumerate((1, 3, 6, 11))),
    "",
])

TRIVIUM = "\n".join([
    "  // State bits s1..s288 of the paper are bits 0..287 here.",
    "  function automatic [287:0] ward_trivium_step(input [287:0] s);",
    "    reg t1, t2, t3;",
    "    begin",
    "      t1 = s[65] ^ s[92]; t2 = s[161] ^ s[176]; t3 = s[242] ^ s[287];",
    "      ward_trivium_step = {s[286:177], t2 ^ (s[174] & s[175]) ^ s[263],",
    "                           s[175:93], t1 ^ (s[90] & s[91]) ^ s[170],",
    "                           s[91:0], t3 ^ (s[285] & s[286]) ^ s[68]};",
    "    end",
    "  endfunction",
    "  function automatic ward_trivium_z(input [287:0] s);",
    "    ward_trivium_z = s[65] ^ s[92] ^ s[161] ^ s[176] ^ s[242] ^ s[287];",
    "  endfunction",
    "",
])

LIBRARY = {"present": PRESENT, "speck": SPECK, "lea": LEA, "trivium": TRIVIUM}
NAMES = frozenset(re.findall(r"function automatic (?:\[[^\]]+\] )?(\w+)",
                             "".join(LIBRARY.values())))
_USE = re.compile(r"\bward_(" + "|".join(LIBRARY) + r")_")


def helpers(expressions: list[str]) -> str:
    """The Verilog functions that these expressions call."""
    used = sorted({m for e in expressions for m in _USE.findall(e)})
    return "\n" + "".join(LIBRARY[name] for name in used) if used else ""
