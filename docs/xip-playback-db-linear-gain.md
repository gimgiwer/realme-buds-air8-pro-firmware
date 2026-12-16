# Main XIP: converting playback dB steps to linear gain

English | [Русский](xip-playback-db-linear-gain.ru.md) · [Volume curves](audio-gain.md#three-18-entry-volume-tables) · [Playback DC headroom](xip-playback-dc-compensation.md)

Firmware **1.1.0.90** converts ordinary signed playback volume steps with a small factor table and repeated binary32 operations. It does not call a general power function on this path. The examples below are **base linear gains before the two further factors**, not applied output levels.

See also: [Playback level and envelope coefficients](xip-playback-level-envelope.md).

See also: [Capture, main and DAC2 gain conversion](xip-codec-gain-quantizers.md).

## Mute state, mute step and unity are different paths

The wrapper at `0x0c09c728` reads its local mute byte and stores the low byte of the requested step even if muted (`0x0c09c72c..0x0c09c730`). If the mute byte is nonzero, the wrapper presents **+0.0** directly to the volume callback when installed and bypasses both later factors. That is a software mute route, not proof of an analog amplifier state.

With the local mute byte clear, `0x0c09c742..0x0c09c748` selects **1.0** for step 0, and a **+0.0** base for a signed step below −98. The −99 table entry takes the latter route; it is not evaluated as `10^(−99/20)`. Both the sentinel and unity then pass through the same two multiplies as ordinary converted steps at `0x0c09c76a` and `0x0c09c770`. The first factor comes from the [DC headroom slot](xip-playback-dc-compensation.md); the other is a separate stored multiplier. The wrapper tail-calls the installed gain callback at `0x0c09c77c` if its pointer is non-null.

## The reduction is greedy, with a rounding threshold on the last chunk

The wrapper caps positive arguments at +50 before passing the converted step from `0x0c09c75a` to `0x0c0b3924`. The core initializes the result to 1.0 and chooses a sign branch **once**. It reduces the magnitude using the first applicable chunk in the following order. A negative step multiplies by the corresponding factor; a positive step divides by it. The gain and remainder operations each round separately in binary32. Zero returns the initial 1.0 in the core too, although the playback wrapper does not call it for zero.

| Test in priority order (remainder in the original sign direction) | Chunk taken | Stored positive multiplier word |
| --- | ---: | --- |
| At least 9 | 9 | `0x3eb5aa1a` |
| At least 3 | 3 | `0x3f353bef` |
| At least 1 | 1 | `0x3f642905` |
| At least 0.5 | 0.5 | `0x3f71adf9` |
| At least binary32 0.05 | 0.1 | `0x3f7d11d1` |
| Below that | Return | No operation |

These values match binary32 roundings of `10^(−chunk/20)`. On the negative branch, `0x0c0b39f6..0x0c0b3a14` strips all applicable 9 dB chunks before the finer comparisons. The rest restarts at that same priority order after every chosen chunk; the positive branch does the analogous divisions at `0x0c0b3958..0x0c0b39d0`. The last comparison uses a distinct threshold of approximately **0.05**, but still takes a whole **0.1** chunk once it matches. The resulting residual can cross zero, and this does not switch the sign branch: the next comparison exits rather than taking the absolute value again. This is a table approximation with rounded intermediate operations, not a general exact decibel exponentiation.

## Exact host examples on the pinned stock image

| Signed step | Source example / route | Chunks | Binary32 base gain |
| ---: | --- | --- | --- |
| −99 | A2DP or initial table sentinel | None | `0x00000000` (0) |
| −21 | Initial table, index 8 | 9 + 9 + 3 | `0x3db68738` (≈0.08912510) |
| −20 | A2DP table, index 8 | 9 + 9 + 1 + 1 | `0x3dcccccd` (≈0.10000000) |
| −18 | Alternate table, index 8 | 9 + 9 | `0x3e00e9fa` (≈0.12589255) |
| 0 | Unity base | None | `0x3f800000` (1) |

The −20 result verifies the earlier “about 0.1” description. Differences between the three table values at index 8 are differences at this local stage only. The table index, pre-factor gain and callback execution do not establish phone volume percentages, audible levels or device behavior.

## Byte evidence

| Half-open file span | Confirmed use |
| --- | --- |
| `[0x08478c,0x08479c)` | Mute byte pointer, requested-step cache pointer, callback pointer slot and binary32 zero. |
| `[0x0847a0,0x0847a8)` | The two additional multiplier pointers. |
| `[0x09ba7c,0x09ba9c)` | Positive threshold, final chunk, five factor words and negative threshold. |

These are **56 newly typed bytes**. The previously documented volume tables are not counted again, and no new code roots are needed. **Reproduce:** `python3 -B analysis/verify_xip_playback_db_linear_gain.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_db_linear_gain.py) verifies the image, static branches, exact literals and synthetic numerical examples without running firmware.
