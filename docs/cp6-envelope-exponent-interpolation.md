# CP slot 6: LLAC envelope exponents and interpolation

English | [Русский](cp6-envelope-exponent-interpolation.ru.md) · [Envelope construction](cp6-post-transform-math.md) · [Stored tables](codec-data-map.md)

In firmware **1.1.0.90**, the worker reached at `0x00200f9c → 0x00207ef0` folds pairs **before** converting the envelope to linear multipliers. Both signs use the same two power-of-two tables, but the negative branch's interpolation weight is computed with one fused operation and is not necessarily the positive branch's weight. This is static local numerical behavior, not an observed playback gain or codec mode.

See also: [LLAC envelope: signed sine coefficients and fused sums](cp6-envelope-trig-basis.md).

## Fold before conversion

After the [16-to-64 interpolation](cp6-post-transform-math.md#from-16-knots-to-64-envelope-values), `0x00207fc8..0x00207fd6` selects the fold for the checked counts P=33–63; P=64 takes the no-fold branch. With K=64−P, `0x00207fea..0x00208002` averages K pairs with a binary32 sum followed by multiplication by ½. The copy at `0x00208048` replaces the prefix with the pair means; `0x00208022..0x0020803e` has already moved the untouched suffix left from index 2K to K. The exponent loop at `0x002080a0` reads from this resulting array and overwrites exactly P entries. These are envelope entries, not PCM frames.

For example, the first two knots −2 and +6 give the initial six entries `[-2, -2, -1, +1, +3, +5]`. For P=62, the first four folded entries are `[-2, 0, +3, +5]`. The second converted entry is 1, not 1.25, which would be the arithmetic mean of the corresponding unfurled multipliers ½ and 2. This example does not identify a runtime envelope.

## Table bounds and signed arithmetic

The copies at `0x0020804c..0x0020805e` and `0x0020807c..0x00208092` use **404** and **104** bytes. The two sources are F[0..100] at `[0x05237c,0x052510)` and I[0..25] at `[0x052510,0x052578)`, where `F[j] ≈ 2^(j/100)` and `I[n] = 2^n`. The 100 multiplier at file `0x034744` is read by `0x00208098`. The interval argument below is a bound for finite `abs(q) < 26`, **not** a claim that the routine validates this domain or that every table index is used on hardware.

Here `f32` marks a separately rounded binary32 operation and `fmaf` a fused multiply-add with one rounding. Index conversions truncate toward zero. All equations describe ordinary values within the stated bound.

```c
n = abs(trunc(q));
if (q < 0) {
    r = f32(n + q);
    j = -trunc(f32(r * 100));
    w = fmaf(-r, 100, -j);
} else {
    r = f32(q - n);
    t = f32(r * 100);
    j = trunc(t);
    w = f32(t - j);
}
b = fmaf(F[j], f32(1 - w), f32(w * F[j + 1]));
a = f32(I[n] * b);
out = q < 0 ? f32(1 / a) : a;
```

The integer index lies in 0–25. The initial residue has magnitude less than 1; subtracting the integer part in this domain is exact for binary32 q. Even the largest binary32 below 1 times 100 rounds to a value below 100, giving j in 0–99 and the endpoint j+1 at most 100. The two fractional reads are at `0x002080da` and `0x002080e2` on the positive branch; the negative branch reads the corresponding entries at `0x0020813a` and `0x0020814a`. Both use a separately rounded higher-table product before fusing the lower-table product. The negative weight at `0x0020813e` uses the unrounded product directly; the reciprocal at `0x0020815a` is taken only after the blend and integer scaling. It is not equivalent to changing the sign of a multiplier.

| Synthetic binary32 q | n | j | Weight word | Result word |
| --- | ---: | ---: | --- | --- |
| +1.375 | 1 | 37 | `0x3f000000` | `0x4025ff18` |
| −1.375 | 1 | 37 | `0x3f000000` | `0x3ec566dc` |
| +0.06 | 0 | 6 | `0x00000000` | `0x3f856f85` |
| −0.06 | 0 | 6 | `0xb4100000` | `0x3f759255` |

Rounded binary32 0.06 is slightly below the exact decimal. Its product by 100 rounds to 6, but the fused negative branch retains a small **negative** weight (about −1.34 × 10⁻⁷), with no separate clamp in the checked operations. Despite this distinction, the given negative example's final result rounds to the same word as the reciprocal of the positive result. The examples describe numerical operation order, not a measured audible difference.

The two arrays and the literal are already in the map. This pass adds no byte-map annotations or roots and makes no classification claim about the adjacent transformed tables. **Reproduce:** `python3 -B analysis/verify_cp6_envelope_exponent_interpolation.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_cp6_envelope_exponent_interpolation.py) pins the image and compares its static operands and bounded synthetic arithmetic without running firmware.
