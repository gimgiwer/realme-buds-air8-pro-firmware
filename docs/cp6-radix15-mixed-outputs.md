# CP slot 6: the remaining eight outputs of the radix-15 butterfly

English | [Русский](cp6-radix15-mixed-outputs.ru.md) · [Outputs 0, 5 and 10](cp6-radix15-third-harmonics.md) · [Outputs 3, 6, 9 and 12](cp6-radix15-fifth-harmonics.md)

This pass traces the eight outputs of the stock **1.1.0.90** CP6 15-pair butterfly that are not at multiples of 3 or 5. Their exact binary32 calculation reuses intermediate values from the two complementary output sets. Together the three reports cover all fifteen outputs of the **local** butterfly at `0x00203458`, not the complete mixed-radix transform, synthesis path or firmware.

See also: [LLAC: full 120-pair transform and output order](cp6-r120-joined-transform.md).

## Shared arithmetic

Use A0, A1, B0 and B1 as defined in the [0/5/10 report](cp6-radix15-third-harmonics.md). Y[5] and Y[10] below are those same rounded pairs. The earlier [3/6/9/12 report](cp6-radix15-fifth-harmonics.md) defines the unshifted centers Cplus and Cminus and the swapped skew pairs A and B. These are inputs to the remaining formulas, not values recovered by subtracting already rounded final outputs. Each pair operation below rounds each component separately to binary32; the sign of a negated addend follows the observed fused instructions.

Each K suffix names the actual CP literal address: K3964 is at `0x00203964`, and the other suffixes follow the same address pattern. Every literal is individually pinned by the checker inside the [already mapped pool](cp6-dsp-code.md#literal-pools) `[0x02ff08,0x02ff64)`.

```text
FA(c,x,k) = b32(c + x*k) with one rounding
S = (A0 + A1) + (B0 + B1)
T = (A0 + A1) - (B0 + B1)
E = (A0 - A1) + (B0 - B1)
F = (A0 - A1) - (B0 - B1)

H = (b32(E.im*K3968), b32(E.re*K3970))
Jplus  = FA( H, S, 1.875)
Jminus = FA(-H, S, 1.875)
W = b32(F*K396c)
Lplus  = (FA(W.re,T.im, K3994), FA(W.im,T.re, K3998))
Lminus = (FA(W.re,T.im,-K3994), FA(W.im,T.re,-K3998))
Pplus = Jplus + Y[10]
Pminus = Jminus + Y[5]

U0 = x[1] - x[4];  U1 = x[11] - x[14]
V0 = x[2] - x[8];  V1 = x[7] - x[13]
Us = U0 + U1;  Ud = U0 - U1
Vs = V0 + V1;  Vd = V0 - V1
D = Us - Vs
R = (b32(D.re*K3980), b32(D.im*K3964))
I = b32((Ud + Vd)*K399c)
Nplus  = (FA( R.im,Vs.im,K3974), FA( R.re,Vs.re,K3984))
Nminus = (FA(-R.im,Us.im,K3978), FA(-R.re,Us.re,K3988))
Oplus  = FA( I, Vd, K39a0)
Ominus = FA(-I, Ud, K39a4)
Q1 = Nplus + Oplus;    Q2 = Nplus - Oplus
Q3 = Nminus + Ominus;  Q4 = Nminus - Ominus
```

The J terms have independently rounded signed products before the two fused center operations; the real branch uses `0x00203646/0x00203746/0x0020373a` and the imaginary branch uses `0x0020365a/0x0020378a/0x0020378e`. L uses its own multiply and FMA/FMS sequences at `0x0020366a/0x00203712/0x00203716` and `0x0020365e/0x0020375a/0x0020375e`. The two N terms come from `0x00203672/0x002036c2` and `0x0020367a/0x002036ce` respectively. The two O terms come from `0x002037b2/0x002037da` and `0x002037d6/0x0020380a`. In particular the cross terms are not one post-rotation common to every output.

## Final grouping and stores

The last stage produces two four-output families. Use the parentheses as written: a state register holding an intermediate such as Pplus−Lplus is rounded before either next addition. The cross terms a0/a1 and b0/b1 do not include the DC pair.

```text
a0 = Cplus + A;   a1 = Cplus - A
b0 = Cminus + B;  b1 = Cminus - B
Y[1]  = (b0 + (Pplus  - Lplus))  + Q1
Y[4]  = (b1 + (Pplus  - Lplus))  - Q1
Y[11] = (b0 + (Pminus - Lminus)) + Q2
Y[14] = (b1 + (Pminus - Lminus)) - Q2
Y[2]  = (a0 + (Pminus + Lminus)) - Q4
Y[8]  = (a1 + (Pminus + Lminus)) + Q4
Y[7]  = (a0 + (Pplus  + Lplus))  - Q3
Y[13] = (a1 + (Pplus  + Lplus))  + Q3
```

| Local output | Real and imaginary word stores |
| --- | --- |
| 1 | `0x002038ea/0x002038fa` |
| 2 | `0x00203902/0x0020392e` |
| 4 | `0x002038f6/0x002038fe` |
| 7 | `0x00203906/0x00203936` |
| 8 | `0x002038aa/0x00203932` |
| 11 | `0x00203916/0x0020391a` |
| 13 | `0x00203926/0x0020393a` |
| 14 | `0x0020392a/0x0020393e` |

For a host-only test, use x[1] = (1,0) and all other input words zero. For Y[4].re the observed grouping yields **`0xbdd612f8`**. Moving Lplus.re out of the parenthesized Pplus.re−Lplus.re term and subtracting it after the b1.re addition yields **`0xbdd61300`** instead. This difference is from ordinary binary32 rounding, not a different twiddle or a sign reversal.

The [checker](../analysis/verify_cp6_radix15_mixed_outputs.py) verifies the instruction witnesses and all 15 natural destinations, joins these eight pairs with the seven previously described, and compares all 30 components to a separate forward direct DFT for a synthetic mixed vector. In that example the difference is less than 0.000005 per component. It does not execute firmware or establish a universal error bound. No new byte annotations or code roots are needed.

```sh
python3 -B analysis/verify_cp6_radix15_mixed_outputs.py unpacked.bin
```
