# CP slot 6: inverse cosine composition of 16 LLAC envelope knots

English | [Русский](cp6-envelope-knot-cosine-composition.ru.md) · [Stored trigonometric literals](cp6-envelope-trig-basis.md) · [Envelope interpolation](cp6-post-transform-math.md) · [Linear multipliers](cp6-envelope-exponent-interpolation.md)

In stock firmware **1.1.0.90**, the floating-point segment immediately before LLAC envelope interpolation composes **16 knots** by adding scaled inverse-cosine terms to 16 already present values. Its 240 signed coefficients, order of accumulation and all 16 stores match the local formula below. This is a symbolic analysis of the arithmetic segment only. The inputs are treated as supplied finite values; their earlier generation and the active device result are outside scope.

See also: [LLAC: from envelope knots to linear gain](cp6-envelope-knot-to-linear-gain.md).

## Inputs and scale boundaries

At `0x002072c2` the local division supplies U[0] from the then-current s14 and s15, with one binary32 rounding. The term U[14] is the local word at sp+4 read at `0x00207bb4`, not another coefficient and not an extra term. The row input order for U[1] through U[15] is s31, s16, s30 through s20 descending, sp+4, and s18. Those names describe the values at the numerical boundary. In particular, s16 initially holds U[2]; later `0x00207978` puts a separate scalar G in s16 for the output update. No origin or unit is assigned to G.

For output index n and term index k, the binary32 coefficient is the nearest-even rounding of **cos((2n+1)kπ/32)**. The actual code loads the signed values from the three [previously typed spans](cp6-envelope-trig-basis.md#checked-file-spans), not by calling cosine. Their exact words match the corresponding sine-grid values. The shared first FMA at `0x002072ce` uses `0x3f3504f3` (rounded 1/√2) and the literal positive zero. The first 15 nonconstant terms then feed every row in **ascending k** order. The pools and the individual accumulators are interleaved in the instruction stream; the order here is the dependency order for each row.

```text
U[0] = b32(A / B)
seed = fma32(U[0], b32(1 / sqrt(2)), +0.0)

for n in 0 .. 15:
    a = seed
    for k in 1 .. 15:
        c = b32(cos((2*n + 1) * k * pi / 32))
        a = fma32(U[k], c, a)
    p = b32(a * bitcast_f32(0x3eb504f3))
    Y[n] = fma32(G, p, Y_before[n])
```

The word `0x3eb504f3` is the separately loaded half-scale value (rounded 1/√8). With ideal real arithmetic the seed, cosine terms and that scale are an orthonormal 16-point inverse cosine transform (DCT-III). The firmware version has additional binary32 rounding, then a fused scaled addition to the prior contents of each destination. It does not merely write the transform output, and it does not first combine G with 1/√8. In these equations, “before” refers to the current contents of the same knot buffer before the arithmetic update, not to an earlier audio frame.

## All final destinations

The stores are not in numerical order, but each offset is written once in this segment. Each last fused operation reads that knot's own pre-existing binary32 value rather than a neighboring knot. For example, knot 11 loads its prior value at `0x00207bfc`, fuses it at `0x00207c00` and stores at `0x00207c08`. In the next interpolation call, the completed set is the same `0x6b0` buffer identified in the [literal report](cp6-envelope-trig-basis.md).

| Knot n | Final store | Knot n | Final store |
| ---: | --- | ---: | --- |
| 0 | `0x00207b7c` | 8 | `0x00207c18` |
| 1 | `0x00207b0c` | 9 | `0x00207aec` |
| 2 | `0x00207abc` | 10 | `0x00207ad4` |
| 3 | `0x00207ad0` | 11 | `0x00207c08` |
| 4 | `0x00207b10` | 12 | `0x00207b38` |
| 5 | `0x00207b14` | 13 | `0x00207ab4` |
| 6 | `0x00207ae8` | 14 | `0x00207c1c` |
| 7 | `0x00207ac0` | 15 | `0x00207c20` |

## Finite host controls

Use binary32 A=1.3, B=1.5 and G=−11/8, with U[k] from `(((37*k+5) mod 31)-15)/17` for k=1..15 and initial knots from `(2*((19*n+3) mod 23)-23)/7`, each rounded to binary32 before use. The division gives `0x3f5ddddd` and the shared seed `0x3f1ce227`. The checker fingerprints all 16 half-scale words and all 16 final knots. Some final words are:

| n | Binary32 Y[n] |
| ---: | --- |
| 0 | `0xc04472e0` |
| 7 | `0x3f7d5aed` |
| 8 | `0x3fa6f673` |
| 11 | `0xc02c3e64` |
| 15 | `0xbeec7c70` |

The maximum absolute difference from a direct double-precision ideal inverse-cosine reference is about **1.406 × 10⁻⁷** for this one synthetic vector. Using a single precombined scale changes both knots 7 and 15. Transposing the cosine matrix or omitting the previous knot values changes all 16. The checker reads 554 instructions in four VFP intervals and two boundary witnesses; it adds no data annotations, instruction roots or claim about execution on earbuds.

```sh
python3 -B analysis/verify_cp6_envelope_knot_cosine_composition.py unpacked.bin
```
