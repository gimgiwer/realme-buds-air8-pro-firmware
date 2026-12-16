# Sensor hub: power weighting of the wind metric

[Русский](sensor-wind-metric-smoothing.ru.md) · [Wind frame analysis and status vote](sensor-wind-event.md#wind-metric-and-decision)

In stock **1.1.0.90**, the wind detector treats a single weak input differently from two weak inputs. This page follows the floating-point indicator between the smoothed spectra and the status decision. Its two band powers do not identify physical microphones or give calibrated wind speed.

## Band power inputs

For positive sizes and divisors with a nonempty in-range band, let `N` be the length at `W+0x84`, `C` the configuration at `W+0xac` and `D` the word at `C+4`. At `0x004cd2ea..0x004cd316` the divisor doubles only when `N == 256`. Integer division gives the bin count `K = (N / (N == 256 ? 2*D : D)) / 2`. The loop sums bins `[3, 3+K)` of the smoothed arrays, not the raw PCM.

At `0x004cd40e/0x004cd416` the routine accumulates the two powers separately. It multiplies each sum by **2⁻⁴⁶** (`0x28800000`) at `0x004cd42c..0x004cd436`, then divides by `K` at `0x004cd454/0x004cd458`. Only the powers take an extra factor of **¼ for N=256** or **16 for N=32** (`0x004cd44e..0x004cd474`). The checked event path uses N=256. Call the resulting powers `A/B` (`s18/s20`), and the mean of the correlation-like terms `q` (`s22` at `0x004cd478`).

When the word at `C+0` is nonzero, `0x004cd484..0x004cd4ac` multiplies copies of the powers by 100,000 and converts them to signed integers for the `wind_energy1` and `wind_energy2` diagnostic. The comparisons use the unconverted powers.

## Candidate choice and smoothing

The base power threshold `b` comes from `C+0x0c` at `0x004cd306`; the indicator boundary `T` comes from `C+0x10` at `0x004cd4b4`. The final floor reloads the base. This pseudocode assumes finite values, stable configuration and separate binary32 operations.

```c
float v;
if (q > T) {
    v = (A < b && B < b) ? 1.0f : q;
} else {
    if      (A < 10*b   || B < 10*b)   v = 1.8f * q;
    else if (A > 800*b  || B > 800*b)  v = 0.2f * q;
    else if (A > 5000*b || B > 5000*b) v = 0.05f * q;
    else                               v = q;
    if (v > T) v = T + 0.01f;
    if (B > 50*A || A > 50*B) v = 1.0f;
}
if (W.update_word == 1) {
    float floor = 0.1f * W.config->base;
    if (A < floor && B < floor) v = T;
    float current = v * f32_from_bits(0x3c23d700);
    float retained = W.metric * f32_from_bits(0x3f7d70a4);
    W.metric = current + retained;
    *output_metric = W.metric;
}
```

**Both powers must fall below the base** to select unity when `q > T`. The first `VCMP` compares `b` with `B`. Its flags reach the first selection through `VMRS`; the intervening comparison against `A` does not replace those flags until the next `VMRS`. Both selections at `0x004cd4d2/0x004cd4da` are `VSELGT s2,s2,s22`: either failed comparison replaces unity with `q`, and the second selection cannot restore unity. The same pattern at `0x004cd5c2/0x004cd5ca` keeps `T` only if **both** powers fall strictly below the final floor.

For `q <= T`, the first test at `0x004cd4ec..0x004cd506` instead takes **either** power below 10×. It precedes the 800× test. In `0x004cd524..0x004cd548`, `s4` holds `5000*b` and `s6` holds `0.05f*q`. The `B` comparison feeds `VSELGT s4,s6,s22`; the `A` comparison feeds `VSELGT s4,s6,s4`. Neither can select `s6` for nonnegative `b` after both 800× tests fail. Even two powers of 6,000 with a base of 1 take the earlier 0.2× path. The threshold replacement precedes the imbalance override at `0x004cd568..0x004cd594`. Exactly 50:1 does not trigger it. Unlike the two gates above, the ratio selections use different destinations: `VSELGT s4,s2,s4` then `VSELGT s2,s2,s4`. Either excessive ratio selects unity. This is not a clamp to `T`.

Reset sets `W+0x7c` to 1 and seeds `W+0x70` with `T` (`0x004cce7c..0x004cce94`). If the word at `W+0x7c` is not exactly 1, both branches skip the metric stores via `0x004cd4e6`. Otherwise the two multiplies and addition at `0x004cd5d6..0x004cd5de` write their result to the retained metric and the caller's `E+0xac` via `0x004cd5e2/0x004cd5e6`. The offset above `T` uses `0x3c23d70a`, distinct from the update weight `0x3c23d700`.

## Synthetic checks

For `b = 1`, `T = previous = 0.625` and updates enabled, the host model gives these values with round-to-nearest binary32 arithmetic. Swapping the powers leaves the result unchanged. These are test inputs, not measured thresholds.

| q | A | B | Selected (rounded) | New metric bits |
| --- | --- | --- | --- | --- |
| 0.75 | 0.5 | 2 | 0.75 | `0x3f2051eb` |
| 0.75 | 0.05 | 0.5 | 1 | `0x3f20f5c2` |
| 0.75 | 0.05 | 0.05 | 0.625 | `0x3f200000` |
| 0.5 | 20 | 1000 | 0.1 | `0x3f1ea7ef` |
| 0.5 | 20 | 1001 | 1 | `0x3f20f5c2` |
| 0.5 | 6000 | 6000 | 0.1 | `0x3f1ea7ef` |

## Data spans

| Half-open unpacked range | Proven use |
| --- | --- |
| `[0x1f4eb8, 0x1f4ebc)` | Zero at `0x004cd6ac` for the accumulators. |
| `[0x1f4ed8, 0x1f4ee4)` | At `0x004cd6cc`: denominator offset ≈10⁻⁷, power scale 2⁻⁴⁶ and diagnostic scale 100,000. |
| `[0x1f5048, 0x1f504c)` | 800 at `0x004cd83c`, read at `0x004cd508`. |
| `[0x1f50c4, 0x1f50e4)` | Eight binary32 literals at `0x004cd8b8`: 5,000, ≈0.05, ≈1.8, ≈0.2, ≈0.01 (offset), 50, ≈0.1 and ≈0.01 (update weight). |
| `[0x1f5144, 0x1f5148)` | Retention ≈0.99 at `0x004cd938`, read at `0x004cd5d2`. |
| `[0x1f51b4, 0x1f51de)` | Energy format string at `0x004cd9a8`, including NUL. |
| `[0x1f51e0, 0x1f51ee)` | `wind_identify` at `0x004cd9d4`, including NUL. |

Run `python3 analysis/verify_sensor_wind_metric_smoothing.py path/to/unpacked.bin` with Capstone. The check reads instructions and literals and tests a host-side model. It does not execute the firmware or establish live thresholds.
