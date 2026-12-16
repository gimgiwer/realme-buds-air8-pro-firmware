# CP slot 8: adaptive group smoothing and approximate exponential

English | [Русский](cp8-fixed-point-detail.ru.md) · [Slot-8 decoder tables](cp8-data-map.md) · [Synthesis and fixed-point FFT](cp8-dsp-code.md)

In firmware **1.1.0.90**, the slot-8 spectral path smooths and clips a signed **group-parameter** array in the decoder. A separate gain path builds a floating-point value from an unsigned integer's bit pattern. These are ordinary internal DSP stages, not clipping of output PCM or measurements of an earbud. This pass identifies **48 bytes in three CP text 8 literal spans** and adds no ranges in CP data 8.

See also: [LHDC v5 local output conversion](cp8-local-audio-math.md).

See also: [LHDC v5: conditioned exponential gain](cp8-conditioned-exponential-gain.md).

See also: [LHDC v5: adaptive group steps before smoothing](cp8-group-step-recurrence.md).

## Smoothing group parameters before spectral scaling

The call at `0x00204ce0` enters the worker at `0x002044f8` with an output pointer obtained from decoder context `+0x9a0`. The worker starts an accumulator at zero and constructs a signed step sequence using the [previously identified table](cp8-data-map.md) at `0x05a768`. The signed product and shift at `0x0020458c..0x00204596` make a common adjustment from the negated sum and a Q31-style context multiplier. It adds that adjustment to the noninitial entries at `0x0020459c..0x002045a6`. Call `0x002045b0` passes the resulting array to `0x0020922c`.

Let `x[0..n−1]` be the array at this helper's input, for group counts `n ≥ 4`. The instructions implement the following outputs before clipping. The shift in the four-term formula is arithmetic, so negative results are not truncated toward zero.

| Output position | Value before clipping | Main witness |
| --- | --- | --- |
| First | `y[0] = x[0]` | `0x0020922e..0x00209230` |
| `1 ≤ i ≤ n−3` | `y[i] = (2 + x[i−1] + x[i] + x[i+1] + x[i+2]) >> 2` | initial sum at `0x00209232..0x00209242`, sliding update at `0x00209252..0x00209274` |
| Penultimate | `y[n−2] = ((x[n−3] + x[n−2] + x[n−1]) × 0x2aaaaaaa) >> 31` | `0x00209288..0x0020929a` |
| Last | `y[n−1] = x[n−2]`, not the original last element | `0x0020928c`, `0x0020929c` |

The caller then clamps each signed output to **[−2560, 1024]** at `0x002045bc..0x002045d6`. The lower limit is stored in the image; the upper limit is an instruction immediate. At `0x00205848` the decoder loads the pointer from the same context field `+0x9a0` for the spectral-scaling call at `0x00205858`. This establishes a parameter path, not a loudness or amplitude limit for PCM samples.

## A gain helper approximates two to a power

On the checked branch, `0x00205bea` calls `0x00209098`. Let `x` be its finite binary32 input. If `x < −126`, the helper returns the raw binary32 bit pattern `0x008000a7` rather than zero. Otherwise it forms `z = x − trunc(x) + (1 if x < 0 else 0)`. The calculation at `0x002090d6..0x00209106` corresponds to multiplying by `2²³` the expression

`x + A + B/(C − z) − D*z`

with the stored binary32 constants approximately `A=121.27405548`, `B=27.72802353`, `C=4.84252548`, `D=1.49012911`. The final subtract is fused, and the formula alone is not a bit-exact correction for finite-precision arithmetic. The helper converts the result to an unsigned integer, then the move at `0x0020910a` reinterprets its bits as binary32. This is consistent with a fast approximation of `2^x`, not a numerical conversion of the integer magnitude back to float. Its caller writes the returned gain at `0x002051e8` and also applies the separate exact scale **2048** at `0x002051f0`.

## Exact stored spans

All file intervals are half-open offsets in the unpacked image. The exponent pool includes the thresholds, the early-return bits, the intermediate word loaded at `0x002090ac`, the rational constants and the bit scale. The intermediate word is overwritten on the ordinary nonnegative-input calculation path; it is not a second low-input return value.

| File interval | Bytes | Confirmed contents |
| --- | ---: | --- |
| `[0x03d328,0x03d330)` | 8 | Signed lower limit and address of the already-documented step lookup |
| `[0x03e0a4,0x03e0a8)` | 4 | Binary32 2048 gain scale |
| `[0x041e18,0x041e3c)` | 36 | Nine words read by the approximate exponential helper |

The adjacent word at `0x03d324` is loaded at `0x00204502` and `0x002045de`, but remains untyped. Excluding the exact pool `[0x03d324,0x03d330)` from the slot-8 walk removes **12 false candidate bytes and five instruction starts**, without adding roots. No adjacent storage in CP data 8 is classified based on mere proximity to a lookup table.

**Reproduce:** `python3 -B analysis/verify_cp8_fixed_point_detail.py unpacked.bin` with Capstone 5. Add `--ranges` for the verified annotation TSV. The [checker](../analysis/verify_cp8_fixed_point_detail.py) verifies the digest, layout, exact literal loads and instruction witnesses without executing the firmware.
