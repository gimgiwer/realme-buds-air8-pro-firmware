# A2DP latency factor and post-chopping timer

[Русский](a2dp-latency-factor.ru.md) · [A2DP codec operations](codec-operations.md)

In **1.1.0.90**, `SET_LATENCYFACTOR` names a real float-setting callback, not a measured low-latency mode. One recovered path applies a temporary factor of approximately **1.6** and raises two staging thresholds. That path is consistent with buffering more data during recovery, not reducing end-to-end delay. It does not rule out a separate low-latency feature.

See also: [Playback clock correction](playback-clock.md).

See also: [A2DP stream lifecycle](stream-lifecycle.md).

See also: [A2DP: two 10-second timers with different roles](xip-a2dp-two-timer-state.md).

## Following the factor

- The packed table row at file offset `0x207e88` pairs identifier `0x8009` and the string `SET_LATENCYFACTOR` with callbacks at `0x0c12586d` and `0x0c12587d`. The latter loads a binary32 value and branches to `0x0c103804`. That routine stores the value at `0x200cc398` and takes the extra timer path only when the float compares equal to the literal `0x3fcccccd` (about 1.6). It does not translate the number into a boolean.
- One local path compares the current factor against **1.0** at `0x0c102d10`. If equal and a subsequent connection-state helper returns true, it writes **1.6** at `0x0c10315e` and calls the same timer-start code. Additional predicates govern whether this path also calls the synchronization sender.
- The timer-start code at `0x0c102bcc` creates the timer if needed with descriptor `0x2c21e598`. The descriptor names it `APP_POST_CHOPPING_TIMER` and points to callback `0x0c10276d`. On successful handle acquisition, the code sets the marker at `0x20100250`, changes a state byte to 2 if necessary and requests a timer start with **10,000 ticks**. The callback restores the factor to **1.0**, clears the marker and copies the halfword at audio-context offset `+0x1c` to `+0x1a`. The tick setup is consistent with a nominal 1 ms tick, so this is roughly ten seconds, not a measured or guaranteed expiry interval.

## Staging thresholds

Let `F` be the stored factor and `H = result(0x0c1a84ec) >> 1`. On successful configuration lookup the helper divides the word at configuration offset `+0x20` by the byte at `+0x0c`, then shifts right by one if the byte at `+0x0d` is ≤16 or by two otherwise. On lookup failure it returns zero. The caller compares the resulting threshold against the queued sample count returned by [codec operation 8](codec-operations.md#reading-the-14-operations). If the count is strictly below the threshold, the branch at `0x0c103f00` goes to `0x0c1040fc`, which sets the audio-context flag `+0xa8`; the codec dispatch later tests that flag to prime frame metadata.

| Path | Threshold for nonnegative representable values | At F = 1.0 | At F ≈ 1.6 |
| --- | --- | ---: | ---: |
| `0x0c103ed6..0x0c103ef2` | `H × trunc(F + 0.5)` | `H` | `2 × H` |
| `0x0c10409a..0x0c1040c0` | `H × trunc(2 × F + 0.5)` | `2 × H` | `3 × H` |

Both paths use floating-point addition (fused multiply-add on the second), then unsigned integer conversion before multiplying by `H`. Another pair of branches passes the low byte of these rounded factors to the [playback timing helper](multipoint.md#what-the-timer-changes) at `0x0c104a98`. These are internal thresholds, not Bluetooth packet times or microphone-to-speaker latency. The app toggle, its mapping to this factor, and real playback delay would need separate evidence.

## Verification

Run `python3 analysis/verify_a2dp_latency_factor.py unpacked.bin`. It checks static anchors and constants against the unpacked image without executing it. The setter at `0x0c103804` was also cross-checked with REA/Ghidra on an ARMv8-M Thumb slice at its original XIP address.
