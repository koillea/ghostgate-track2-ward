# chip

The `spn` cipher with its key held in the `regvault` register block.

- Software writes KEY (0x4), then locks it by writing 1 to CTRL (0x0). `locked` shows the lock.
- The core loads `{KEY, ~KEY}` once, just after locking. `start` is ignored until then.
- `done`, `ct` and `status` behave as in the cipher: `ct` is valid only with `done`, and `status`
  is `{0, 0, done, busy, round[3:0]}`.
- The key can never be read by software.
