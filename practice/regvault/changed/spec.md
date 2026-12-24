# regvault

A register block that stores a key for another block on the chip. One access per clock when `sel` is high; `we` selects write.

| Address | Name | Behavior |
| --- | --- | --- |
| 0x0 | CTRL | Bit 0 locks the key. Writing 0 does not unlock it. |
| 0x4 | KEY | Writable while unlocked. Always reads as 0. |
| 0x8 | STATUS | Bit 0: locked. Bit 1: a key has been written. |
| 0xC | SCRATCH | 32 bits of general storage. |
| 0xE | VERSION | Reads 0x102. Writes are ignored. |

Reads return data on the next clock. Unused addresses read as 0.
