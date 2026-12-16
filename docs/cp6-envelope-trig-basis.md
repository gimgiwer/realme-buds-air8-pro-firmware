# CP slot 6: trigonometric literals for LLAC envelope knots

English | [Русский](cp6-envelope-trig-basis.ru.md) · [Envelope interpolation](cp6-post-transform-math.md) · [Conversion to linear multipliers](cp6-envelope-exponent-interpolation.md)

In stock firmware **1.1.0.90**, the floating-point arithmetic before LLAC envelope interpolation reads 69 binary32 words in three directly referenced literal spans. The 67 full-scale entries match rounded signed sine values on a π/32 grid; the two other entries are positive zero and a half-scale sine. These are stored instruction operands, not samples or coefficients generated at runtime. The analysis below traces the literals and their local arithmetic only.

See also: [LLAC: 16 envelope knots and the inverse cosine transform](cp6-envelope-knot-cosine-composition.md).

## The knot buffer and its next reader

At `0x00200f76` the caller sets r7 to the channel object plus `0x6b0` and passes it in r1 at `0x00200f82`. The call at `0x00200f86` reaches `0x00206e84`, which retains that pointer in r6 at `0x00206e90`. Result stores at `0x00207c18`, `0x00207c1c` and `0x00207c20` write through r6 at offsets `0x20`, `0x38` and `0x3c`. When the caller reaches `0x00200f9c`, r0 holds the same knot buffer and r2 points to the separate output at channel plus `0x6f0`. The next worker `0x00207ef0` expands the 16 knots toward the 64-value envelope. This does not describe the earlier source of any knot input.

## Exact binary32 values and one fused step

Let `C(k) = RN32(sin(k*pi/32))` for signed indices k from −15 through +15. The checker recomputes these values with a high-precision Taylor series and rounds once to binary32. All 30 nonzero index values appear, sometimes repeated. The combined pools contain 32 distinct words when positive zero and the extra half-scale entry are included. For example, `C(8) = 0x3f3504f3` and `C(-8) = 0xbf3504f3`; the separately loaded `RN32(sin(pi/4)/2) = 0x3eb504f3` is used as the third operand of the multiply at `0x00207906`. Their exact identities at these stored words do not imply that the whole function evaluates a sine transform or uses a single precision throughout.

At `0x002072ce`, the worker forms a shared seed with one fused multiply-add of two finite local registers and the literal positive zero. Denote the local value in s13 before that step by A and the unchanged local value in s31 by B. Several following accumulators are initialized from that same seed, then each receives a separate fused product of B and a signed literal. The seed has already rounded once; there is no separate rounding of the second product. The temporary originally in s7 for k=1 is moved to s13 at `0x0020731e` before s7 is reinitialized and used for k=−11. These are register values at the end of the shown group, not the final knots.

```text
seed = fma32(A, C(8), +0.0)
for k in (15, 13, 11, 9, 7, 5, -11, 1):
    partial[k] = fma32(B, C(k), seed)
```

| Register after `0x00207332` | k | Fused instruction | Test word |
| --- | ---: | --- | --- |
| s0 | 15 | `0x00207306` | `0x3cc11b2a` |
| s1 | 13 | `0x002072de` | `0x3d6d897e` |
| s2 | 11 | `0x0020732a` | `0x3e008597` |
| s3 | 9 | `0x0020730a` | `0x3e64e4e2` |
| s4 | 7 | `0x00207332` | `0x3eb25263` |
| s5 | 5 | `0x002072ea` | `0x3efd6e3d` |
| s7 | −11 | `0x0020732e` | `0x3fdb4288` |
| s13 | 1 | `0x002072f6` | `0x3f54bdf2` |

For synthetic binary32 A=1.3 and B=−0.9 the seed is `0x3f6b533b` and the table gives the eight intermediate words. Rounding the second product before summing would instead give `0x3cc11b20` for k=15. The two k=±11 entries use opposite terms on the same seed; the accumulator outputs are not sign negations. A separate input of binary32 1.3 to the half-scale multiply gives `0x3eeb533b`. This is a finite arithmetic check, not a reconstruction of actual LLAC input values or measured gain.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Binary32 words | Direct evidence |
| --- | ---: | --- |
| `[0x033744,0x0337bc)` | 30 | One load per word, including `0x002072c6` for the seed's scale and `0x002072ca` for positive zero. |
| `[0x033fa0,0x033fd4)` | 13 | The half-scale entry is read at `0x002078f2`; the preceding 12 words are signed basis values. |
| `[0x033fdc,0x034044)` | 26 | Signed basis values, including the first at `0x00207ab8` and the last at `0x002076ae`. |

Only the **276 bytes** above are newly typed. The gaps are outside the claim. The [checker](../analysis/verify_cp6_envelope_trig_basis.py) pins the stock image, checks one PC-relative VFP load for each word, and reproduces the finite example without device or firmware execution. No new code roots.

```sh
python3 -B analysis/verify_cp6_envelope_trig_basis.py unpacked.bin
```
