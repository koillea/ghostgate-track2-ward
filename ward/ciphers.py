"""Reference models of standard lightweight ciphers, stored locally (the contest is offline).

Each model works on plain integers. How a design packs bits and words into its registers is
not fixed by the standards, so each model takes a `variant`; the reference check finds the
variant from the design's own answers on random inputs (see ward/reference.py).
Every model is checked against its official test vectors in tests/test_reference.py.
"""

from __future__ import annotations

from functools import lru_cache

M32 = 0xFFFFFFFF


def _rol(x: int, s: int, w: int = 32) -> int:
    s %= w
    return ((x << s) | (x >> (w - s))) & ((1 << w) - 1)


def _ror(x: int, s: int, w: int = 32) -> int:
    return _rol(x, w - s % w, w)


# -- PRESENT-80 (Bogdanov et al., CHES 2007) ---------------------------------------------

_SBOX = (0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2)
_PERM = tuple((16 * i) % 63 if i != 63 else 63 for i in range(64))


@lru_cache(maxsize=4096)
def present80(block: int, key: int, variant: int = 0) -> int:
    del variant  # one convention: 64-bit block and 80-bit key as integers
    state, k = block & ((1 << 64) - 1), key & ((1 << 80) - 1)
    for rnd in range(1, 32):
        state ^= k >> 16
        state = sum(_SBOX[(state >> (4 * i)) & 0xF] << (4 * i) for i in range(16))
        state = sum(((state >> i) & 1) << _PERM[i] for i in range(64))
        k = _rol(k, 61, 80)
        k = (_SBOX[k >> 76] << 76) | (k & ((1 << 76) - 1))
        k ^= rnd << 15
    return state ^ (k >> 16)


# -- Speck 64/128 (Beaulieu et al., 2013) -----------------------------------------------

@lru_cache(maxsize=4096)
def speck64_128(block: int, key: int, variant: int = 0) -> int:
    """variant bit 0 swaps the block's words; bit 1 reverses the key's word order."""
    x, y = (block >> 32) & M32, block & M32
    if variant & 1:
        x, y = y, x
    words = [(key >> (32 * i)) & M32 for i in range(4)]  # k0, l0, l1, l2 (standard)
    if variant & 2:
        words.reverse()
    k, ls = words[0], words[1:]
    for i in range(27):
        x = ((_ror(x, 8) + y) & M32) ^ k
        y = _rol(y, 3) ^ x
        new = ((k + _ror(ls[i], 8)) & M32) ^ i
        ls.append(new)
        k = _rol(k, 3) ^ new
    return (y << 32 | x) if variant & 1 else (x << 32 | y)


# -- LEA-128 (Hong et al., WISA 2013; KS X 3246) ----------------------------------------

_DELTA = (0xC3EFE9DB, 0x44626B02, 0x79E27C8A, 0x78DF30EC)


def _words(value: int, variant: int) -> list[int]:
    """variant bit 0: word 0 is the top word; bit 1: bytes swapped inside each word."""
    words = [(value >> (32 * i)) & M32 for i in range(4)]
    if variant & 1:
        words.reverse()
    if variant & 2:
        words = [int.from_bytes(w.to_bytes(4, "little"), "big") for w in words]
    return words


def _unwords(words: list[int], variant: int) -> int:
    if variant & 2:
        words = [int.from_bytes(w.to_bytes(4, "little"), "big") for w in words]
    if variant & 1:
        words = list(reversed(words))
    return sum(w << (32 * i) for i, w in enumerate(words))


@lru_cache(maxsize=4096)
def lea128(block: int, key: int, variant: int = 0) -> int:
    x = _words(block, variant)
    t = _words(key, variant)
    for i in range(24):
        d = _DELTA[i % 4]
        t[0] = _rol((t[0] + _rol(d, i)) & M32, 1)
        t[1] = _rol((t[1] + _rol(d, i + 1)) & M32, 3)
        t[2] = _rol((t[2] + _rol(d, i + 2)) & M32, 6)
        t[3] = _rol((t[3] + _rol(d, i + 3)) & M32, 11)
        rk = (t[0], t[1], t[2], t[1], t[3], t[1])
        x = [_rol(((x[0] ^ rk[0]) + (x[1] ^ rk[1])) & M32, 9),
             _ror(((x[1] ^ rk[2]) + (x[2] ^ rk[3])) & M32, 5),
             _ror(((x[2] ^ rk[4]) + (x[3] ^ rk[5])) & M32, 3),
             x[0]]
    return _unwords(x, variant)


# -- Trivium (De Canniere and Preneel, eSTREAM) -----------------------------------------

def _bit_place(i: int, n: int, variant: int) -> int:
    """Where bit i (0 = first) of an n-bit standard string sits in the design's integer."""
    byte, bit = divmod(i, 8)
    if variant & 1:
        byte = n // 8 - 1 - byte
    if variant & 2:
        bit = 7 - bit
    return 8 * byte + bit


@lru_cache(maxsize=1024)
def trivium(key: int, iv: int, bits: int = 64, variant: int = 0) -> int:
    """`bits` keystream bits. Variant bits 0-1 place the key and IV bits, bits 2-3 place
    the keystream bits (see _bit_place). With the key and IV read as little-endian byte
    strings, the eSTREAM test vectors use variant 3."""
    load, out = variant & 3, variant >> 2 & 3
    s = [0] * 289  # s[1..288]
    for i in range(80):
        s[i + 1] = (key >> _bit_place(i, 80, load)) & 1
        s[i + 94] = (iv >> _bit_place(i, 80, load)) & 1
    s[286] = s[287] = s[288] = 1
    stream = 0
    for step in range(4 * 288 + bits):
        t1 = s[66] ^ s[93]
        t2 = s[162] ^ s[177]
        t3 = s[243] ^ s[288]
        if step >= 4 * 288:
            n = step - 4 * 288
            stream |= (t1 ^ t2 ^ t3) << _bit_place(n, bits, out)
        t1 ^= (s[91] & s[92]) ^ s[171]
        t2 ^= (s[175] & s[176]) ^ s[264]
        t3 ^= (s[286] & s[287]) ^ s[69]
        s[2:94] = s[1:93]
        s[1] = t3
        s[95:178] = s[94:177]
        s[94] = t1
        s[179:289] = s[178:288]
        s[178] = t2
    return stream


# name -> (model, widths of its arguments, output width, number of variants)
BLOCK = {
    "present": (present80, (64, 80), 64, 1),
    "speck": (speck64_128, (64, 128), 64, 4),
    "lea": (lea128, (128, 128), 128, 4),
}
STREAM = {"trivium": (trivium, (80, 80), 16)}


def family(name: str) -> str | None:
    """The cipher a spec's function name refers to, as in "PRESENT-80_enc" or "Trivium_ks"."""
    plain = name.lower()
    for known in (*BLOCK, *STREAM):
        if plain.startswith(known):
            return known
    return None
