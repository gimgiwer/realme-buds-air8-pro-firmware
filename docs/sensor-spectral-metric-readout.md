# Sensor hub: when the FIR convergence metric is read

[Русский](sensor-spectral-metric-readout.ru.md) · [FIR control path](sensor-fir.md#when-the-adaptive-path-updates) · [Spectral coefficient update](sensor-spectral-state-update.md#coefficient-recurrence-and-convergence-metric)

Static analysis of unpacked **1.1.0.90**. `F` is the parent FIR context and `S = F[+0x60]` is its secondary spectral context. The metric here is the raw sum of squared packed coefficient increments at `S+0xac` for the one-partition path, not microphone level or post-limit coefficient energy.

## One comparison after draining the staged audio

The `0x004c5872` call writes the spectral metric during each 160-sample step. The parent then consumes that block, compares the **old** staged count with 320, and returns to `0x004c583e` for another step if needed (`0x004c58a0..0x004c58b0`). The metric getter and streak helper are **after** the loop (`0x004c58b2..0x004c58be`). For consecutive eligible 240-sample inputs from an empty buffer, the [1, 2, 1, 2 step pattern](sensor-fir-signal-path.md#subtraction-sign-and-240-to-160-staging) therefore gives **one comparison per input**, not one per step. On a two-step input the second step overwrites the first metric; there is no mean, maximum or test of both. If the total count is below 160, the `0x004c5836` jump goes directly to the same getter without recomputing the metric; that does not happen for the checked contiguous 240-sample case.

The constructor copies `cfg+8` into `F+0x1d0` (`0x004c306a..0x004c3070`). At `0x00549fe0..0x00549fea` the FIR configuration is copied from a caller-supplied pointer into `0x2031a384`, which is passed in `r2` to the constructor at `0x0054a07c`. This identifies the source field, not a fixed threshold for the user's earbuds. In `0x004c6578..0x004c6584`, `VCMP` compares **threshold versus metric** and `VMRS` transfers the flags. `BLE` takes the reset path when the threshold is smaller, equal, **or unordered**; for example, a NaN comparison does not grow the streak. [Arm: VFP comparison flags](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/condition-codes-4-floating-point-comparisons-using-vfp).

```c
// For one eligible parent invocation, after any 160-sample steps:
float m = S.step_square_sum;
if (!F.latched) {
    F.streak = (m < F.threshold) ? F.streak + 1u : 0u;
    if (F.streak == 30u)
        store_halfword(F, 0x1c0, 0x0101);  // bytes +0x1c0 and +0x1c1
}
if ((F.frame_index & 3u) == 0)
    extract_time_domain_coefficients();   // not necessarily a bank write
```

The check at `0x004c58c2..0x004c58c8` does **not** reload the latch. A frame that reaches a streak of 30 can still extract coefficients if its index is divisible by four; the early return with internal result 5 is checked before spectral work on later eligible invocations (`0x004c48f0..0x004c4904`). Thus 30 refers to successive accepted **comparisons**, not 30 secondary steps or a fixed wall-clock time.

## Rearm and diagnostic readout

In the current invocation's pre-processing branch, if the copied flag `F+0x19c` and the existing latch are both nonzero, the code writes halfword **0x0001** at `F+0x1c0` and clears the streak and frame index (`0x004c48a0..0x004c48ce`). It clears the latch byte `+0x1c1` while setting the adjacent byte to 1. The input flag is the low byte of word `C+8` when the snapshot is updated (`0x004c45c8..0x004c45dc`, `0x004c4722..0x004c472a`); this branch tests the snapshot, not an asserted hardware switch. The next comparison at `0x004c48d0..0x004c48ec` can set the latch by a separate **positive signed frame limit**, but only when the index is strictly greater than it. Rearm has just zeroed the index, so this frame-limit test cannot immediately latch again on that branch. Rearm is distinct from the explicit coefficient-clear routine at `0x004c662c`.

A separate optional diagnostic saves the **same sampled metric** in `s16` at `0x004c58ba`. If coefficient processing reaches `0x004c5e18` with `F+4 != 0`, it forms a displayed `delta_W` integer by multiplying by binary32 **10,000,000** (`0x4b189680` from `0x004c5f20`) and truncating to signed integer for finite in-range results. The `%de-7` argument is this scaled integer, not the threshold value and not what the comparison uses. In the same format string, `stop_cnt` is the word at `F+0x3c` before the current increment, **not** the consecutive-comparison count at `F+0x1c4` (`0x004c5e2e..0x004c5e60`, `0x004c58ca..0x004c58d0`). There is no claim that the firmware prints this in every mode.

## Exact new data spans

| Half-open unpacked range | Proven use |
| --- | --- |
| `[0x1eddc4, 0x1edddf)` | 26-byte convergence diagnostic format and NUL, referenced at `0x004c6598`. |
| `[0x1edde0, 0x1eddf7)` | 22-byte `detect_fir_convergence` string and NUL, referenced at `0x004c659a`. |

Only the two referenced strings are newly typed (50 bytes). The one intervening byte is not included, and the optional metric format and scale are already typed. Verify with `python3 analysis/verify_sensor_spectral_metric_readout.py path/to/unpacked.bin` (Capstone). No firmware code or hardware was run.
