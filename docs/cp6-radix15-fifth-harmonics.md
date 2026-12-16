# CP slot 6: radix-15 outputs at indices 3, 6, 9 and 12

English | [Русский](cp6-radix15-fifth-harmonics.ru.md) · [Outputs 0, 5 and 10](cp6-radix15-third-harmonics.md) · [First-stage radix-8](cp6-radix8-butterfly.md)

In stock **1.1.0.90** CP6, four more local outputs of the in-place 15-pair butterfly use two shared center calculations and two complex cross terms. These are outputs **3, 6, 9 and 12**, not final synthesis samples. With the [previously traced outputs](cp6-radix15-third-harmonics.md), seven of the fifteen local pairs now have exact operation formulas. This pass does not infer the eight remaining pairs from DFT identities.

See also: [LLAC 15-pair stage: last eight outputs and full check](cp6-radix15-mixed-outputs.md).

## Shared inputs and separate center operations

The second-stage kernel at `0x00203458` is the [same caller-established butterfly](cp6-radix15-third-harmonics.md#groups-and-the-exact-sum-order). Use the same A0, A1, B0 and B1 pair sums and the same DC pair from its outputs 0, 5 and 10. For these four additional pairs, the order in the center adjustment differs from the −1.5 path: the coefficient is **−1.25**, and the input T omits both x[0] and x[5]+x[10]. The other contribution multiplies a separately grouped difference by literal `0x3f0f1bbd` (about 0.559017). The kernel then uses one positive and one negated addend in the two fused operations at `0x002036f6/0x002036fe` for real and `0x00203726/0x0020373e` for imaginary.

Each ordinary operation below rounds to binary32 before the next operation. FMA(c,x,g) computes c+x×g with one rounding. Replacing the order by a direct mathematical sum over residue classes does not preserve those intermediate roundings.

```text
Z0 = x[3] + x[12];  Z1 = x[6] + x[9]
W = (A0 + A1) + (B0 + B1)
T = (Z0 + Z1) + W
U = ((A0 - A1) - (B0 - B1)) - (Z0 - Z1)
M = b32(U * Kmix)                         # componentwise
Cplus  = FMA( M, T, -1.25)                # componentwise
Cminus = FMA(-M, T, -1.25)                # componentwise

D0 = (x[6] - x[9]) + ((x[1] - x[4]) + (x[11] - x[14]))
D1 = (x[3] - x[12]) - ((x[2] - x[8]) + (x[7] - x[13]))
S = D0 + D1

A.re = FMA(-b32(D0.im * KiA), S.im, KiS)
A.im = FMA(-b32(D0.re * KrA), S.re, KrS)
B.re = FMA( b32(D1.im * KiB), S.im, KiS)
B.im = FMA( b32(D1.re * KrB), S.re, KrS)

Y[3]  = DC + (Cplus  - A)
Y[6]  = DC + (Cminus + B)
Y[9]  = DC + (Cminus - B)
Y[12] = DC + (Cplus  + A)
```

D0 and D1 come from `0x00203582/0x002035a2` and `0x00203586/0x0020357a` respectively. The real output cross terms use the imaginary input differences, and vice versa. The signed literals implement the arithmetic above; there is no separate conjugation of the stored output. The parenthesized inner additions and subtractions are rounded **before** the final addition of DC.

## Literal and store witnesses

All seven words below are in the [already mapped pool](cp6-dsp-code.md#literal-pools), not new annotations.

| Term | Exact binary32 word | Unpacked file offset |
| --- | --- | --- |
| KrB | `0xbeb9feb1` | `0x02ff08` |
| KrS | `0xbf167918` | `0x02ff0c` |
| KrA | `0xbfc4f8c4` | `0x02ff10` |
| KiB | `0x3eb9feb1` | `0x02ff14` |
| KiS | `0x3f167918` | `0x02ff18` |
| KiA | `0x3fc4f8c4` | `0x02ff1c` |
| Kmix | `0x3f0f1bbd` | `0x02ff38` |

| Local output | Real and imaginary final additions | Real and imaginary stores |
| --- | --- | --- |
| 3 | `0x00203876/0x00203882` | `0x002038ee/0x002038f2` |
| 6 | `0x002037f6/0x00203826` | `0x0020381e/0x00203842` |
| 9 | `0x0020383a/0x0020383e` | `0x0020390a/0x0020390e` |
| 12 | `0x00203886/0x0020388a` | `0x0020391e/0x00203922` |

For a host-only example, let x[1].re be the binary32 word `0x3f800002` and all other words be zero. Y[3].re and Y[12].re are both **`0x3e9e377c`**. Rounding the −1.25 × T.re product before adding M.re instead gives **`0x3e9e377e`** in both slots. A separate mixed complex vector uses all 15 pairs; its four reconstructed pairs agree with an independent forward DFT to within 0.000001 per component in that example.

The [checker](../analysis/verify_cp6_radix15_fifth_harmonics.py) pins the stock image and witnesses these formulas, literals and output positions. It does not execute firmware. No byte annotations or code roots are added.

```sh
python3 -B analysis/verify_cp6_radix15_fifth_harmonics.py unpacked.bin
```
