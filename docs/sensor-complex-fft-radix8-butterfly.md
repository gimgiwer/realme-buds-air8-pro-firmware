# Sensor complex FFT: radix-8 butterfly arithmetic

English | [Русский](sensor-complex-fft-radix8-butterfly.ru.md) · [Radix entry and section geometry](sensor-complex-fft-radix-entry.md) · [Ordered output swaps](sensor-fft-permutation.md)

The shared radix-8 worker in stock **1.1.0.90** uses a fixed binary32 square-root constant and fused additions and subtractions. This reconstruction preserves the operation order of all eight outputs of its **zero-phase group** and of one representative output on the rotated path. It describes the local butterfly, not a bit-exact port of the whole transform or evidence about actual microphone samples.

See also: [Sensor complex FFT: complete transform checks](sensor-complex-fft-composition.md).

## Group positions and precision

Write the eight inputs as pairs `x[p] = (r[p], i[p])`, where lanes `p=0..7` are read at the stride described in the [radix entry report](sensor-complex-fft-radix-entry.md). Result `y[p]` is written in the corresponding lane, before the separate complex FFT permutation. A zero-phase group means **table-row index zero**, not zero-valued input or output. On that path there is no final sine/cosine multiplication, but the butterfly itself still multiplies by the literal `t = 0x3f3504f3` loaded at `0x00540176`.

In the pseudocode, `add` and `sub` each round one result to binary32. `plus(y,x)` means one fused rounding of `y + t*x`; `minus(y,x)` means one fused rounding of `y - t*x`. The finite oracle uses round to nearest, ties to even. It does not model signed-zero details or exceptional floating-point inputs.

## Exact staging before the stores

The zero-phase body at `0x005401ec..0x00540394` first combines the four pairs at distance four. The even-numbered outputs then use the sums of those pairs; the odd-numbered outputs use staged differences. The outer signs at `0x00540260..0x00540268`, `0x005402e0..0x005402ec` and `0x00540308..0x00540320` matter when cancellation is present. In particular `nr` and `ni` below are **separate subtractions in reverse order**, and the two three-term differences must not be reassociated merely because they are algebraically equivalent in real arithmetic.

```text
sums(v):
    x04, x26 = add(v0,v4), add(v2,v6)
    x15, x37 = add(v1,v5), add(v3,v7)
    return add(x04,x26), add(x15,x37), sub(x04,x26), x15, x37

differences(v):
    z = sub(v1,v5)
    return sub(v0,v4), sub(v2,v6), sub(v6,v2),
           add(sub(z,v7),v3), add(sub(z,v3),v7)

er, or, edr, r15, r37 = sums(r)
ei, oi, edi, i15, i37 = sums(i)
vr, ur, nr, pr, qr = differences(r)
vi, ui, ni, pi, qi = differences(i)

A, B = minus(vr,qr), plus(vr,qr)
C, D = plus(nr,pr),  plus(ur,pr)
E, F = minus(vi,qi), plus(vi,qi)
G, H = plus(ui,pi),  plus(ni,pi)

y[0] = (add(er,or),              add(ei,oi))
y[1] = (add(B,G),                sub(F,D))
y[2] = (add(sub(edr,i37),i15),   add(sub(edi,r15),r37))
y[3] = (add(A,H),                add(ur,minus(E,pr)))
y[4] = (sub(er,or),              sub(ei,oi))
y[5] = (add(ui,minus(A,pi)),      add(E,C))
y[6] = (add(sub(edr,i15),i37),   add(sub(edi,r37),r15))
y[7] = (sub(B,G),                add(D,F))
```

For example, the real and imaginary values of lane 1 come from `VADD` at `0x00540338` and `VSUB` at `0x00540330`, then land in the same pair at `0x0054036a` / `0x0054037c`. The analogous lane-3 and lane-5 computations each include a second fused subtraction, rather than a single common product followed by a sign flip.

## Rotation of the first nonzero branch

The other body starts at `0x00540490`. For one direct comparison, its lane-1 pre-rotation values reproduce the two expressions above at `0x005405dc` and `0x005405d0`. It reads `c = cos(angle)` and the stored, unnegated `s = sin(angle)` at `0x00540408` and `0x00540444`. At `0x00540638..0x00540660` it separately rounds `im*s` and `-re*s`, then fuses the cosine products: the stored result is `(fma(re,c,rounded(im*s)), fma(im,c,rounded(-re*s)))`. The two stores are at `0x0054068a` / `0x0054068e`. This is the forward sign convention. Moving the separately rounded product from sine to cosine is not justified by the algebra alone.

## Reproducible finite example

The artificial input pairs are `(0.1,0.2), (0.3,-0.4), (-0.5,0.6), (0.7,-0.8), (-0.2,0.1), (0.4,0.3), (-0.6,-0.5), (0.8,0.7)`, each component rounded once from its decimal spelling. The zero-phase pair words are:

| Lane | Real word | Imaginary word |
|---:|---|---|
| 0 | `0x3f800000` | `0x3e4cccce` |
| 1 | `0xbe1f5ebe` | `0x3f3504f1` |
| 2 | `0x3f800000` | `0x3f7fffff` |
| 3 | `0xc016c2b9` | `0xbe65a576` |
| 4 | `0xc059999a` | `0x3f19999a` |
| 5 | `0x403d2920` | `0xbf3504f2` |
| 6 | `0x3f800000` | `0xbf199998` |
| 7 | `0x3f41714a` | `0x3f1fcfc5` |

Replacing each inner fused operation with separate multiplication and addition changes lane 1 to `0xbe1f5ec2` / `0x3f3504f2`, a difference of four units in the last place in the real word and one in the imaginary word. On a synthetic group with the same inputs but table-row index 1, lane 1 uses the equivalent stored coefficient pair `0x3f7ec46d` / `0x3dc8bd36` across the factor 1, 2 and 4 routes. Its rotated output words are `0xbdaf42eb` / `0x3f380d8a`. These values are offline predictions of the stated arithmetic, not outputs recorded from hardware.

The [offline checker](../analysis/verify_sensor_complex_fft_radix8_butterfly.py) checks the pinned image and the exact operation witnesses and rounds the finite examples with rational arithmetic. The worker and coefficient were mapped previously, so this pass adds no byte spans or code roots.
