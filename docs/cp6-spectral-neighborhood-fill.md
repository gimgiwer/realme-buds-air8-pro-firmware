# CP slot 6: two-pass filling of zero spectral neighborhoods

English | [Русский](cp6-spectral-neighborhood-fill.ru.md) · [Earlier spectral and overlap work](cp6-post-transform-math.md) · [Next spectral scaling](cp6-spectral-scale-reconstruction.md) · [Different slot-8 fill](cp8-spectral-zero-run-fill.md)

In stock firmware **1.1.0.90**, the CP6 call at `0x00200f42` reaches `0x00206b0c`. With finite spectral words already supplied, it collects every eligible zero neighborhood before writing anything back to that spectrum. This is a local spectral operation, not output PCM dithering. The source of the input words, selector and initial state is outside scope.

See also: [LLAC: spectral fill and subsequent gain](cp6-spectral-fill-gain-join.md).

## Scan every center, including the last bin

The helper clears a separate **960-byte** index area at `0x00206b24..0x00206b2c`. For the checked lengths N=220 and 240, the selector test at `0x00206b30` determines the first center and radius:

| Selector | First center | Radius R |
| --- | ---: | ---: |
| 50 | 12 | 2 |
| Other | 6 | 1 |

The left edge starts at first center minus R and advances by one. The right edge is the smaller of left+2R and N−1 at `0x00206b68..0x00206b70`. Thus the largest eligible center is **N−1**, even though its upper neighborhood is shorter. The binary32 comparison at `0x00206b88` treats positive and negative zero alike. A center is recorded at `0x00206bf0` only if every word in its inclusive neighborhood compares equal to zero. At `0x00206ba2` the collected count is checked before the separate write loop. A rejected center neither adds an index nor advances the signed state.

## Exact centered update and fill value

The worker divides the rounded binary32 conversion of its signed integer q by 16 as part of a fused subtraction from one half at `0x00206b3c..0x00206b50`. Each accepted center then advances the signed state by the low-halfword recurrence at `0x00206bb8..0x00206bc2`. The choice at `0x00206bc6..0x00206bcc` uses the **new** centered state. It multiplies the precomputed value by +½ for a negative state, and by −½ otherwise, including state zero. The sign of the stored result need not equal the multiplier's sign, since the precomputed value is not made nonnegative.

```text
indices = [c for c in first .. N-1
           if all(X[i] == 0 for i in c-R .. min(c+R,N-1))]
v = fma32(-RN32(q), 1.0/16.0, 0.5)
for c in indices:                      # ascending; no writes while collecting
    state = ((31821*(state+32768) + 13849) mod 65536) - 32768
    X[c] = RN32(v * (0.5 if state < 0 else -0.5))
```

All other bins keep their original bit patterns. The mask and centering implement the same low-16-bit arithmetic on both signs of the supplied state. There is no second threshold, separate saturation or post-fill normalization in this helper.

## Synthetic controls

The inputs are zero except where stated; every seventh zero, starting at index 0, is negative zero to check the equality rule. In the sparse controls the nonzero bins are indices [5,14,215] for N=220 and [11,22,234] for N=240, with values [1.25,−0.875,0.5] respectively. “Eager” means writing immediately at an accepted center before scanning the next center; that deliberately wrong model can make a later zero neighborhood appear nonzero.

| N | Selector | q | Initial state | Centers in batch / eager | Final batch state |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 220 | 49 | 1 | 0 | 214 / 107 | 20826 |
| 240 | 50 | 1 | 0 | 228 / 76 | 31372 |
| 220 | 49 | 9 | −123 | 207 / 104 | −8564 |
| 240 | 50 | 9 | −123 | 216 / 72 | −14483 |

All four batch cases include the last bin. The 220-bin sparse case first records indices 7–12 and then 16, because the nonzero bin at 14 rejects centers 13–15. Its first new value is `0x3d000000` (+1/32) although its chosen multiplier is negative. With the synthetic q=8 and initial state 10499, the first update reaches state zero and writes `0x80000000` at center 6, not `0x00000000`. These checks distinguish comparison, scheduling and sign behavior without using native input data.

The [checker](../analysis/verify_cp6_spectral_neighborhood_fill.py) pins the stock image, ordinary call, exact operations and all four full-array fingerprints. The 244-byte helper at `[0x0330c8,0x0331bc)` and the existing 1/16 literal at `0x0331bc` are already mapped. No new roots, data spans, device use or firmware execution.

```sh
python3 -B analysis/verify_cp6_spectral_neighborhood_fill.py unpacked.bin
```
