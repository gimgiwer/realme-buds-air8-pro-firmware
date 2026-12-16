# Wear detection and media behavior (1.1.0.90)

English | [Русский](wear-behavior.ru.md) · [Capacitive sensing](capsensor.md) · [Gesture settings](gesture-settings.md)

**Putting on or taking off a bud does not unconditionally send Play or Pause.** The sensor callback both posts a wear-state event and calls a separate media-policy helper. The regular Play path requires a per-device marker; the wait before a command varies. Only the earbud firmware was examined. A phone may handle a request differently or not act on it.

See also: [Wear controls: three separate time intervals](xip-wear-media-timing.md).

## State update and media policy are separate

After the sensor callback's existing gates, removal (sensor code 24) calls `0x0c081158` at `0x0c0fed3c` to post application event 14, then calls `0x0c081fe4(0)`. Insertion (sensor code 23) calls `0x0c08103c` at `0x0c0fed4a` to post event 13, then calls `0x0c081fe4(1)`. The media helper does not wait for the state-event handler to run. The state numbering and sensor gates are described in [capacitive sensing](capsensor.md).

The regular media path consults setting **4**. At `0x0c091aa4`, the code copies a block from `0x200cefe2` via `0x0c07e680`, searches the first **21** two-byte key/value records after the count byte, and returns zero if no key matches. The defaults at `0x2c1d87a8` include `04 01` at `0x2c1d87ae`. That is evidence the setting starts enabled when defaults are loaded, not proof of the user's saved setting. A separate branch at `0x0c082052` can skip these regular checks: if both mode getters `0x0c0ecbe8()` and `0x0c0ecb9c()` are nonzero, it passes `0x44` for insertion or `0x46` for removal to `0x0c0f9ffc`. The two mode bytes are not assigned an app-facing name here.

## Regular paths and delays

The common worker `0x0c081f3c` can requeue itself with the same argument after **250** app-timer units, or pass work to a peer-related helper under separate conditions. Its local handlers are `0x0c081d70` for insertion and `0x0c081e8c` for removal. Both operate only for numeric activity states **0, 6 or 26** (mask `0x04000041`), a nonzero setting 4, and zero from guard `0x0c091820()`. The mask alone does not identify a phone's playback state. The insertion worker can cancel the outstanding Pause callback when local wear state is 4; the removal worker can cancel the outstanding Play callback when local state is 3.

| Operation | Immediate branch | Delayed branch |
| --- | --- | --- |
| Removal | When `0x0c081a2c` allows Pause and cooldown byte `0x200d2e9a` is clear, `0x0c081ef0` takes a timestamp and sets a per-device marker before requesting `0x46`. | When that device predicate is false and the cooldown is clear, `0x0c081f14` queues `0x0c081c6d` after **1,000** units. This callback checks the then-selected device and cooldown again. It sets the marker on success but does not write the timestamp in this path. |
| Insertion | The worker first requires a nonzero marker at `0x200d2eb8 + device index`. When `0x0c081aac` returns zero and cooldown byte `0x200d2e99` is clear, `0x0c081e18` clears the marker and timestamp and requests `0x44`. | When the device predicate returns nonzero and the cooldown is clear, `0x0c081e08` queues `0x0c081c39` after **1,000** units. The outer worker subsequently consumes the marker if it is still set. The callback clears the then-selected device's timestamp and rechecks the predicate and cooldown. |

Through `0x0c081bdc`, requests either reach the local command function or are routed to a peer-related helper. The command handler at `0x0c0f9e90` also checks connection state; the two AVRCP key branches send press/release pairs. On this path the outgoing key updates the cooldown bytes via `0x0c081d0c`: Pause sets the pause cooldown and clears the play cooldown; Play does the reverse. `0x0c081a19` clears both after **1,500** timer units. A separate one-shot check at `0x0c081e44` accepts a nonzero timestamp whose converted elapsed value is **≤1,200**, then clears that slot whether accepted or not. Neither limit is a deadline for the user to put the bud back.

Run `python3 analysis/verify_wear_behavior.py unpacked.bin`. It verifies callsites, settings defaults, control masks and AVRCP output anchors without executing firmware.
