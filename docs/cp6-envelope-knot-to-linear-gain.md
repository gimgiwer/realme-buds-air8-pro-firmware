# CP slot 6: from envelope knots to linear gains

English | [Русский](cp6-envelope-knot-to-linear-gain.ru.md) · [Knot arithmetic](cp6-envelope-knot-cosine-composition.md) · [Post-transform envelope overview](cp6-post-transform-math.md) · [Exponent tables and rounding](cp6-envelope-exponent-interpolation.md)

Stock **1.1.0.90** expands the local CP6 envelope's 16 knots to 64 values, optionally merges a prefix, and then converts the remaining values to linear gains. This follows the actual knot-to-envelope handoff and identifies a separate rounding step in the interpolator. All examples stop at the local gain array; they do not model earlier inputs or how later stages use the gains.

## A direct handoff between two distinct buffers

The caller supplies the knot destination at channel +`0x6b0` to `0x00206e84` at `0x00200f76..0x00200f86`. Once that call returns, it passes the same knot pointer in r0 and the separate channel +`0x6f0` destination in r2 at `0x00200f90..0x00200f9c`. The next worker `0x00207ef0` keeps those pointers in r8 and r7 respectively. Its requested envelope count P comes through r1. The input and destination are not the same buffer, and P is not a PCM sample count.

## Preserve two separate roundings before the fused interpolation

The first two output words copy knot X[0] at `0x00207f34..0x00207f36`. For each of the 15 intervals i=0..14, the code writes four words at weights 1/8, 3/8, 5/8 and 7/8 in that order. The first is a single fused multiply-add of the rounded difference and 1/8. For the other three, the separate multiplication by 3, 5 or 7 rounds **before** the fused multiply-add by 1/8. The distinct multiplication instructions are `0x00207f58`, `0x00207f70` and `0x00207f8c`. A single FMA using k/8 is algebraically equivalent but need not give the same binary32 word.

After the 15 intervals, the two extra values at indices 62 and 63 use the last increment **X[15]−X[14]**, with base X[15] and k=1,3. They are extrapolated, not repetitions of the last knot. The k=3 multiplication at `0x00207fc0` is separate here too.

```text
step(x, d, k):
    return fma32(RN32(k*d), 0.125, x)

E = [X[0], X[0]]
for i in 0 .. 14:
    d = RN32(X[i+1] - X[i])
    E += [step(X[i], d, k) for k in (1, 3, 5, 7)]
tail = RN32(X[15] - X[14])
E += [step(X[15], tail, k) for k in (1, 3)]

K = 64 - P                    # checked domain: P in 33 .. 64
F[0:K] = [RN32(RN32(E[2*i] + E[2*i+1]) * 0.5) for i in 0 .. K-1]
F[K:P] = E[2*K:64]
gain[i] = stock_finite_pow2_map(F[i])
```

The fold is a distinct step before exponentiation. The pair loop at `0x00207ff2..0x00207ffe` adds before multiplying by ½. The copy at `0x00208048` installs the folded prefix after the retained suffix has moved. The P=64 branch at `0x00207fce` skips this fold. For the stated counts, neither extrapolated word is in the folded prefix, even at P=33, where the 62 prefix words become 31 means. The finite signed exponent map writes back into the same local array at `0x002080fa` or `0x00208162`; it reads the two [already verified plain tables](cp6-envelope-exponent-interpolation.md).

## One complete synthetic envelope chain

The initial 16 knots use the earlier [inverse-cosine fixture](cp6-envelope-knot-cosine-composition.md#finite-host-controls), not native input values. This fixes the input words while allowing a direct check of the next stages. Eliminating the rounded integer multiplier changes **22 of the 64** interpolated words. Repeating the final knot instead of extrapolating changes both final gains in every checked shape.

| P | Changed gain words if exponentiation comes before folding | Changed gain words with a single k/8 FMA |
| ---: | ---: | ---: |
| 33 | 30 | 3 |
| 49 | 14 | 11 |
| 62 | 1 | 16 |
| 63 | 0 | 17 |
| 64 | 0 | 17 |

For P=63 the sole folded pair contains two identical copies of the first knot, so this fixture does not distinguish the two exponentiation orders there. For P=64 there is no fold to reorder. Across the five shapes the final two gain words are **`0x3f2a0d7d`** and **`0x3f0e592c`**. The [checker](../analysis/verify_cp6_envelope_knot_to_linear_gain.py) pins every folded-array and gain-array word by SHA-256, with no new roots or data annotations. No firmware or hardware was run.

```sh
python3 -B analysis/verify_cp6_envelope_knot_to_linear_gain.py unpacked.bin
```
