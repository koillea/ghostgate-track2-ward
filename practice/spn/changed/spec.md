# spn

An 8-round substitution-permutation cipher with a 32-bit block and a 64-bit key.

- `key_load` stores `key_in` when the core is idle. The key cannot be read back.
- `start` begins an encryption of `pt` when the core is idle. `busy` is high while it runs.
- Every encryption takes exactly 8 rounds plus a final key addition. `round` counts them one at a time.
- `done` is high for one clock with the result on `ct`. At all other times `ct` is 0.
- `status` is `{0, 0, done, busy, round[3:0]}`.
- `blocks` counts finished encryptions.
