# guard

A debug access guard. One command per clock while `valid` is high; the answer appears on the next clock.

| cmd | Name | Behavior |
| --- | --- | --- |
| 1 | SETPW | Stores the password once after reset. Later attempts give `err`. |
| 2 | LOGIN | Opens a session if `data` equals the password, otherwise `err`. |
| 3 | LOGOUT | Closes the session. |
| 4 | WRITE | Writes the secure register. Needs a session. |
| 5 | READ | Reads the secure register on `resp`. Needs a session. |
| 6 | PING | Returns the data of the previous PING. |

After 3 wrong passwords in a row, LOGIN is refused with `err` until reset.
