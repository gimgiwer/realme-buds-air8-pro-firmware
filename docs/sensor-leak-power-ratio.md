# Sensor hub: per-lane leak power ratio

English | [Русский](sensor-leak-power-ratio.ru.md) · [Caller and frame gates](sensor-frame-processing.md#flags-and-conditional-detector-paths) · [Wind metric](sensor-wind-metric-smoothing.md)

The local helper `0x004ccac4` in **1.1.0.90** accumulates an average of ratios between two smoothed spectral powers. On a separate call it converts that average to a dB-like score and updates a per-lane code. The wind metric gates the caller; it is not the ratio calculated here.

## Two powers per accumulation call

At `0x004c93bc..0x004c93ca` the caller passes the lane object and two float-array pointers from its per-lane records, at `E+0x68+12*i` and `E+0x74+12*i`. The lane object’s counter at +`0x1c` is compared as unsigned against `N` at +`0x08`. If the counter is smaller, this call increments it and takes the accumulation path. Each sum uses exactly array indices **1–10**, starting at byte offset 4 and ending at byte offset 40. Index 0 is not read. The diagnostic names the first and second powers `ff_energy` and `fb_energy`; these names do not identify physical microphones.

For a positive configured `N`, positive denominator, finite arithmetic and stable lane state, the accumulation at `0x004ccadc..0x004ccbbc` is:

```c
A = f32(f32(A * 0.9f) + f32(sum_bins_1_through_10(x) * 0.1f));
B = f32(f32(B * 0.9f) + f32(sum_bins_1_through_10(y) * 0.1f));
Q = f32(Q + f32(A / f32(B * f32_from_u32(N))));
```

Here `A/B/Q` occupy lane offsets +`0x20`, +`0x24`, +`0x28`. The sums are sequential binary32 additions in ascending bin order. `f32_from_u32` converts an unsigned integer numerically; `f32` rounds one operation. An accumulation call returns the stored code at +`0x59` without classifying the new powers. The next eligible call after `N` such updates evaluates `Q` without adding another sample. Thus `Q` is a mean of ratios, not the ratio of two final or averaged powers.

## Score and state update

At `0x004ccc60..0x004cccb6`, the helper reinterprets the accumulated `Q` as an unsigned word `u`, takes `m = bits_to_f32((u & 0x007fffff) + 0x3f000000)`, and evaluates the following approximation. The operations are individually rounded to binary32; the constants below are the nominal values of the stored float words.

```c
float z = f32(f32_from_u32(u) * 0x1p-23f);
float a = f32(z - 124.22551727294922f);
float b = f32(m * -1.4980303049087524f);
float c = f32(-1.7258800268173218f / f32(m + 0.35208871960639954f));
float score = f32(f32(f32(a + b) + c) * 3.0103001594543457f);
```

The bit-mantissa expression approximates `log2(Q) * 3.0103`. It is not a calibrated acoustic quantity. If the word at +`0x04` is nonzero, a separate diagnostic at `0x004ccbd6..0x004ccc5c` uses the same approximation on the final `A/B`, while logging each power multiplied by 0.01 and converted to signed integer. That diagnostic does not change the ratio used by the classifier.

| Finite score band | Streak offset | Inhibit offset | Code | Label in diagnostic |
| --- | --- | --- | ---: | --- |
| >25 | `+0x38` | `+0x48` | 1 | No leak |
| >20 and ≤25 | `+0x3c` | `+0x4c` | 2 | Low |
| >15 and ≤20 | `+0x40` | `+0x50` | 3 | Normal |
| ≤15 | `+0x44` | `+0x54` | 4 | Strong |

On each evaluation, the helper increments only the matching streak and clears the other three. It stores the code and clears the matching streak only when the incremented streak is **strictly greater** than the unsigned word at +`0x0c` and the matching inhibit word is zero. Otherwise the previous code stays in place. The code store is at `0x004ccd7a`. The common tail at `0x004ccdae..0x004ccdb6` clears the four words at +`0x1c..0x28` (counter, both smoothed powers, accumulated ratio) and returns the stored byte. It does not clear all four streaks. These are counts of eligible calls and evaluations, not a measured duration.

A synthetic two-update batch with all ten bins set to 1 in the second input and to 100 then 1 in the first gives `Q ≈ 73.94737` and score bits `0x419582bd` (≈18.68884). Its score is in band 3, but a code store still depends on the streak and inhibit tests.

## Byte evidence

| Half-open unpacked range | Bytes | Contents |
| --- | ---: | --- |
| `[0x1f45cc, 0x1f45e8)` | 28 | Optional logging scale and six score literals in sensor segment 4 |
| `[0x1f45e8, 0x1f4619)` | 49 | Strong-leak diagnostic plus NUL |
| `[0x1f461c, 0x1f464d)` | 49 | Normal-leak diagnostic plus NUL |
| `[0x1f4650, 0x1f4658)` | 8 | Smoothing words `0x3f666666` and `0x3dcccccd` |
| `[0x1fad6a, 0x1fadb4)` | 74 | FF/FB power-and-ratio diagnostic plus NUL in sensor segment 5 |

Run `python3 -B analysis/verify_sensor_leak_power_ratio.py unpacked.bin` with Capstone 5. The checker verifies the pinned image, arithmetic and state branch operands, exact data spans and synthetic batches. It does not run the firmware or establish physical leak thresholds.
