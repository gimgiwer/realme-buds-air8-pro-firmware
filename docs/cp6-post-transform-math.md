# CP slot 6: LLAC overlap output and spectral shaping

English | [Русский](cp6-post-transform-math.ru.md) · [Stored synthesis windows](cp6-coefficients.md) · [Output staging](cp6-synthesis-state.md) · [Other LLAC data](codec-data-map.md)

In firmware **1.1.0.90**, the length-220 and length-240 LLAC synthesis paths use the same proportional overlap layout. Before synthesis, the worker can fill quiet spectral neighborhoods and builds its envelope by interpolation and endpoint extrapolation. This pass proves sample and state footprints, not the contents of the stored windows or acoustic behavior.

See also: [LLAC spectral scaling routines](cp6-spectral-scale-reconstruction.md).

See also: [CP6 envelope exponent interpolation](cp6-envelope-exponent-interpolation.md).

See also: [LLAC: spectral neighborhoods and delayed writes](cp6-spectral-neighborhood-fill.md).

## Which samples use history?

The synthesis call at `0x00200c00` uses the working output at channel `+0x7f0` and the retained overlap buffer H at channel `+0xbb0`. The branch at `0x002064ea..0x002064f2` chooses the kernel by transform length N. All intervals below are half-open in float sample positions. The products use the selected window coefficients and transform scratch; this pass does not reconstruct the coefficients.

| Stage | N=220 | N=240 | Confirmed arithmetic |
| --- | --- | --- | --- |
| First output part | `[0,55)` | `[0,60)` | Old H plus a product (`0x0020678c`, `0x00206526`) |
| Middle output part | `[55,165)` | `[60,180)` | Old H minus a product (`0x00206866`, `0x002065aa`) |
| Final output part | `[165,220)` | `[180,240)` | Negative product, with no old H operand (`0x0020691e`, `0x00206626`) |
| Overlap buffer written for the next call | H `[0,165)` | H `[0,180)` | Separate products replace the same history interval after the output stores |

For length 220, the three output sections combine four-word loops with scalar tails of 3, 2 and 3. The length-240 sections need no scalar tails. Each length reads old H for exactly **three quarters** of its output and writes that many new history words, not N history words. The lengths and split do not establish an observed playback latency.

## Spectral fill and gain on the checked branch

The call at `0x00200f42` reaches `0x00206b0c`. For the ordinary finite spectral array it records a center only if its analyzed neighborhood contains all zeros. The radius is one bin with the first center at 6, or two bins with first center at 12 when the local parameter equals 50. Scans are bounded by the final bin; the selected centers are collected before the fill stores. The sign branch at `0x00206bc6..0x00206bdc` writes one of `±(½ × (½ − q/16))`, where q is the scalar passed to this helper. The sign comes from an integer recurrence with constants 31,821 and 13,849 and a 16-bit intermediate. This is a local spectral fill rule, not output PCM dithering.

The following call at `0x00200f4e` reaches `0x00206c04`. It sends binary32 10 and `(a+b)/28` to a common float helper at `0x00206c20`; the returned value scales complete groups of four spectral values in place. The floor division by four is at `0x00206c24`, and this loop has no scalar remainder. The evidence here does not assign a physical gain unit to a, b or q.

## From 16 knots to 64 envelope values

The call at `0x00200f9c` reaches `0x00207ef0`, before the [previously documented base-two scaling](codec-data-map.md#scaling-without-a-general-power-function-on-this-path). With knots `x[0..15]`, the worker first duplicates `x[0]` at output 0 and 1. Its loop at `0x00207f38..0x00207f9e` emits 15 groups of four values: for each segment i, it evaluates `x[i] + w × (x[i+1]−x[i])` at `w = 1/8, 3/8, 5/8, 7/8`. At `0x00207fa0..0x00207fca` it instead uses `x[15] + w × (x[15]−x[14])` for w=1/8 and 3/8. Those last two values are **extrapolated**, not copies of the final knot.

For a requested envelope count P in 33–63, `0x00207fd0..0x00208048` folds the first `2 × (64−P)` values into pairwise means, then preserves the remaining values in order. The result has P values. A count of 64 bypasses this fold. These are envelope values, not output PCM frames.

The only new stored span here is the four-byte binary32 constant **1/16** at file offset `[0x0331bc,0x0331c0)`, read at `0x00206b3c`. The interpolation constants are instruction immediates; the map gains no new coefficient-table span or instruction root.

**Reproduce:** `python3 -B analysis/verify_cp6_post_transform_math.py unpacked.bin` with Capstone 5. Add `--ranges` for the one verified annotation. The [checker](../analysis/verify_cp6_post_transform_math.py) confirms the image digest, literal, arithmetic and loop witnesses without running the firmware.
