# Playback clock correction in the TWS sync path

[Русский](playback-clock.ru.md) · [A2DP buffering](a2dp-latency-factor.md) · [Image map](firmware-map.md)

The **1.1.0.90** image adjusts a playback rate ratio around a reference just below 1. This mechanism does not change the number of frames held in the A2DP queue. These are programmed ratios and control-state values, not measurements of clock drift, synchronization accuracy or listening latency.

See also: [Playback synchronization guards and PID arithmetic](xip-playback-sync-records.md).

See also: [Fractional clock steps for playback and capture](xip-codec-fractional-step.md).

## Initial ratios and PID state

The initialization call at `0x0c120276` reaches `0x0c1267a0`. It writes the following single-precision values to the sync state at `0x20105558` (addresses below use execution aliases unless labeled otherwise):

| Offset | Initial value | Raw word | Evidence |
| --- | ---: | --- | --- |
| +0x00, +0x10, +0x8c | ≈0.99992001 | `0x3f7ffac2` | Load at `0x0c1267b2`, stores at `0x0c1267c6` / `0x0c1267cc` / `0x0c1267ce` |
| +0x04, +0x14 | ≈+0.00050000 | `0x3a03126f` | Load at `0x0c1267ae`, stores at `0x0c1267be` / `0x0c1267c2` |
| +0x08, +0x18 | ≈−0.00050000 | `0xba03126f` | Load at `0x0c1267b4`, stores at `0x0c1267c8` / `0x0c1267ca` |
| +0x24, +0x28, +0x2c | 0.25, ≈0.002, ≈0.4 | `0x3e800000`, `0x3b03126f`, `0x3ecccccd` | `app_tws_ibrt_audio_sync_pid_setup` diagnostic at `0x0c1267dc`, stores at `0x0c126800..0x0c12680a` |

History at +0x30 through +0x3c is zeroed in this init. The reference and bounds can later be replaced: `0x0c126730` loads them from a four-word argument, and `0x0c1266a4` changes the reference while preserving the previous difference between the working ratio and the reference. The initial limits are therefore not permanent.

## How a correction reaches playback

`0x0c126d36` calls the incremental PID helper (`0x0c10174c`) with the substructure at +0x24. The helper uses current error `e`, two previous errors `e1` / `e2`, and previous controller output `y1`. The three float terms are proportional to `e − e1`, `e`, and `e − 2 × e1 + e2`. The result is:

```text
y = y1 + 0.25 × (e − e1) + 0.002 × e + 0.4 × (e − 2 × e1 + e2)
q_new = clamp(q_old + 0.5 × y, reference + lower_offset, reference + upper_offset)
```

The formula states the operations, not the exact rounding order of the fused instructions. `0x0c101768..0x0c101794` updates error history and output, `0x0c126d4e` adds half the output to the working ratio, and the compares at `0x0c126d56` and `0x0c126fd0` implement the upper and lower bounds. The initial bounds add to roughly **0.999419987 through 1.000419974** as float32: about ±500 ppm around the **reference**, not around exactly 1. With zero history and a synthetic error of 0.01, the first update already crosses the upper bound and the host model clamps it there. This is an arithmetic example, not a radio measurement.

There is also a mode-switch threshold. Once the count at +0x78 reaches at least 10, `0x0c126600` can switch state byte +0x20 from 1 to 2 when the signed average at +0x80 is in [−30, 30]. It switches 2 to 1 at absolute magnitude ≥60. Both transitions store the **same gains**, so these two values are not distinct coefficient profiles. The average is built at `0x0c126c1a..0x0c126c7a` using up to ten entries; the physical unit of this field is not established here.

At `0x0c126da4` the new ratio is passed to the update wrapper (`0x0c101638`). Its synchronized path compares the float32 against the stored value at `0x201002e8` and skips the update on equality. Otherwise it sends the correction `ratio − 1` with stream selector 0 at `0x0c101682`.

## Holdoff is an iteration count

One reset path stores 50 at `0x200cda48` (`0x0c126974` / `0x0c1269a4`). The same word appears in the `app_tws_ibrt_audio_sync_tune_skip_next_cnt` setter and getter (`0x0c1276c8`, `0x0c1276f4`). At `0x0c1261ee` the sync callback calls `0x0c127700`: it subtracts one only if the word is positive. While the count is nonzero, the branches after `0x0c1012dc` and `0x0c125776` skip their normal sync tune actions. This does **not** make the value a 50 ms timer or show that every local clock update is inhibited.

## Two hardware-facing routes

The update can reach the locked `af_codec_direct_tune` path (`0x0c1a5d88`) via `0x0c1a76de` / `0x0c1aa520`, or use the wrapper's alternate path. The direct routine checks byte `0x200c8da9` via `0x0c09ade4`. The byte is **1 in the .data initializer** at unpacked offset `0x23ed2d`.

- **Nonzero**, for stream 0: `0x0c09f4b0` checks that its codec and fractional-step path are enabled. It forms an unsigned base step by scaling a rate ratio by `2^30` (for ratios below 4). At `0x0c09f532..0x0c09f540` it adds the signed truncated product of that step and the correction, and writes the result at `0x403000ec`. Enable bit `0x100` at `0x403000e4` is cleared before the write and set afterward.
- **Zero**: `0x0c0a411c` looks up a saved 64-bit clock word for the selected slot. It limits finite correction to about ±0.005, multiplies the word by that correction in float, and adds the integer delta to the saved word. `0x0c018c14` writes the result as two halfwords and three high bits via register IDs `0x252f`, `0x2530` and `0x2531`. This is a separate clock-word trim, not a second clamp of the PID error.

These paths establish what the firmware would write under those conditions. Neither the initial flag nor the static branch graph proves which route is used in every call or listening session.

**Check:** `python3 analysis/verify_playback_clock.py unpacked.bin` (Capstone 5). It checks the binary anchors and models the clamp arithmetic without running firmware or accessing hardware.
