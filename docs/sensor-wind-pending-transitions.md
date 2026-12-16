# Sensor wind vote: pending transitions and observed status

English | [Русский](sensor-wind-pending-transitions.ru.md) · [Wind state and vote](sensor-wind-event.md) · [Metric smoothing](sensor-wind-metric-smoothing.md)

The local wind state machine in stock **1.1.0.90** distinguishes the raw candidate, current vote, accepted vote and output status. A pending transition holds its own target. In particular, a new vote during a pending transition does **not** retarget it; and a zero completion count can overwrite the intermediate code in the same visit, before the caller observes anything. This is static control flow, not a measured transition time or a wind-speed calibration.

## Fields and start gates

This trace starts after the previously documented [raw classifier and vote](sensor-wind-event.md). Let W denote its state, and C the configuration pointed to by `W+0xac`. On this update route, `0x004cd5ea..0x004cd5f8` increments the elapsed word before raw classification and the vote. The state-machine comparison later takes the latest vote, not the current contents of the output byte.

| Field | Role on this route |
|---|---|
| `W+0x68 / +0x69` | Previous raw candidate / current raw candidate |
| `W+0x6a` | Current vote from the history |
| `W+0x6b` | Saved odd target of the pending transition |
| `W+0x74` | Unsigned elapsed update count |
| `W+0x78` | Pending direction: 0 none, 1 down, 2 up |
| `W+0x80` | Accepted vote, copied **when starting** a transition, not every visit |

At `0x004cd85a..0x004cd89e` the vote is compared with the accepted vote. With pending direction zero, a lower vote starts when the elapsed count is at least `C+0x3c`; a higher vote uses `C+0x44`. Equality to a start threshold is sufficient; equality of vote and accepted vote is not a transition. A qualifying start resets the elapsed count, writes the direction and reaches the target-dependent stores at `0x004cd8d8..0x004cd906`. It copies the vote into both the pending target and the accepted vote. The intermediate output is the lower target plus one (downward) or the higher target minus one (upward).

## Completion is a second check in the same visit

At `0x004cd90a..0x004cd960` the completion check uses the **saved target** and the current elapsed count, not the latest vote. For a downward transition, it requires equality to `C+0x40` and a target in the mask `0x2a` (1, 3 or 5). An upward transition uses `C+0x48` and mask `0xa8` (3, 5 or 7). The masks operate on a bit shifted by the target value. A successful completion writes the saved odd target, marks the status as written and clears the pending target, direction and elapsed count at `0x004cd960..0x004cd96e`. It does not roll back the accepted vote.

```text
elapsed += 1
written = false
if direction == 0 and qualifying_start(vote, accepted, elapsed):
    direction = down if vote < accepted else up
    elapsed = 0
    output = vote + (1 if direction == down else -1)
    target = accepted = vote
    written = true
if direction != 0 and elapsed == finish[direction] and admitted(target, direction):
    output = target
    target = direction = elapsed = 0
    written = true
return written
```

When a transition stays pending, a different freshly computed vote can change the history's vote field without changing the saved target or accepted vote. A newly qualified start and its completion are **not mutually exclusive**: the final comparison sees the count reset to zero during the start. In a synthetic up transition 1→3 with completion count 0, the code writes intermediate 2 and then replaces it with 3 before returning 1; for 3→1 down with completion count 0 it similarly finishes at 1. This does not establish that the chosen configuration uses zero.

For a separate synthetic start threshold of 2 and up completion count of 2, starting from accepted 1 and elapsed 0:

| Visit | Current vote | Elapsed after visit / direction | Saved target / accepted | Last output |
|---:|---:|---|---|---:|
| 1 | 3 | 1 / none | 0 / 1 | 1 (unchanged) |
| 2 | 3 | 0 / up | 3 / 3 | 2 |
| 3 | 7 | 1 / up | 3 / 3 | 2 (unchanged) |
| 4 | 7 | 0 / none | 0 / 3 | 3 |

The caller can distinguish a written status from an unchanged output: the shown routine returns the write flag at `0x004cd99a`, not the output byte as its return value.

## Checked file spans

The raw-state hysteresis uses two stored copies of binary32 −0.035 (`0xbd0f5c29`) and one positive copy (`0x3d0f5c29`). The earlier negative word is read at `0x004cd610` and `0x004cd640`; the later copy is read at `0x004cd678`, and the positive word is read at `0x004cd65e`, `0x004cd696` and `0x004cd6d8`. These offsets shift raw thresholds, not the pending completion count.

When diagnostic output is enabled, `0x004cd97a..0x004cd996` reads the metric and current output byte even on a visit without a write. It separately rounds metric ×1000 (`0x447a0000`) and truncates it to a signed integer for display alongside that output byte. The format is `wind_indictor=%de-3, wind_status=%d` as stored. For finite synthetic ±0.1239, the displayed integer components are ±123; formatting does not alter the metric or vote.

| Half-open file range | Bytes | Direct operands |
|---|---:|---|
| `[0x1f5148,0x1f514c)` | 4 | Earlier negative hysteresis word |
| `[0x1f51f0,0x1f51fc)` | 12 | Later negative and positive hysteresis words, then display scale |
| `[0x1f51fc,0x1f5220)` | 36 | NUL-terminated display format |

Total **52 bytes**, excluding alignment outside these spans. No new roots. The [offline checker](../analysis/verify_sensor_wind_pending_transitions.py) verifies the pinned image and direct branch/operand witnesses and reproduces the synthetic sequences without executing firmware.
