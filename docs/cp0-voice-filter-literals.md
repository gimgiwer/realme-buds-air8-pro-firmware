# CP slot 0: beamformer control score and complex statistics

English | [Русский](cp0-voice-filter-literals.ru.md) · [Slot-0 entry points](cp0-code.md) · [Noise-suppression ratios](cp0-voice-nominal-math.md)

Static trace for firmware **1.1.0.90**. The ordinary `bf_3mic_vpu` processing callback at `0x00205730` calls two different local workers at `0x0020578e` and `0x002057c8`. The two workers update different per-bin state and have different denominator guards. Nothing below identifies a physical microphone or a measured acoustic response.

See also: [CP0 voice spectral kernels](cp0-voice-bin-kernels.md).

## Control score and directional hold

The worker at `0x002044f8` recomputes its score on the branch where its selector argument is zero. Across an inclusive configured interval, the loop at `0x0020459a..0x00204646` exponentially smooths both input powers and their complex cross-product. For each bin it forms `|C|² / (P₁P₂ + 1e-30f)` from the updated values, multiplies by a stored bin weight, and accumulates the score. It also sums the two sets of updated powers separately. Parameter setup at `0x00204482..0x0020449a` multiplies the separate power threshold by **65,536** before storing it; this does not establish a physical level unit.

For finite values, `0x00204648..0x00204684` proposes flag **1** only if the weighted score is **strictly below** its threshold and the larger power sum is **strictly above** the power threshold. A nonzero selector skips score recomputation and reuses the saved proposal. If proposal and latched flag agree, the disagreement counter resets. Otherwise it increments; the flag changes only when the count is **strictly greater** than the direction-specific state word: +0x40 when changing toward 1 and +0x44 when changing toward 0 (`0x00204534..0x00204548` / `0x00204694..0x002046a0`). The caller saves the returned flag at context +0x5d and uses it to select another local processing branch. This does not assign a physical meaning to the flag.

## Separate cross-statistic update and determinant floor

The worker at `0x00205444` maintains four float32 fields per bin: two diagonal power terms and the real/imaginary parts of a cross term. For ordinary finite input, `0x0020559c..0x002055f2` updates all four with the current bin only when **Im(X·conj(Y)) < 0**. At a nonnegative imaginary cross term it leaves the four stored terms unchanged, but continues the output calculation. Inside the configured inclusive interval it uses those terms directly. Outside that interval, `0x00205600..0x00205644` divides the cross term by `sqrt(abs(P₁) × abs(P₂)) + 1e-10f` and uses 1 for both diagonal terms in the subsequent calculation. The shared path at `0x002054ac..0x002054d8` floors the resulting `P₁P₂ − |C|²` at **1e-15f** before taking its reciprocal.

## Exact inline data

Offsets are half-open in the unpacked image. The three spans total **28 new typed bytes** without new walk roots or overlap with existing instruction candidates.

| Unpacked range | Proven float32 values in file order | Annotation |
| --- | --- | --- |
| `[0x021618, 0x02161c)` | 65,536 | `cp0-bf-power-threshold-scale` |
| `[0x0217dc, 0x0217e4)` | 0, 1e-30 | `cp0-bf-control-score-literals` |
| `[0x022788, 0x022798)` | 1e-10, 1e-15, 0, 1e-30 | `cp0-bf-cross-statistic-literals` |

Reproduce with `python3 analysis/verify_cp0_voice_filter_literals.py unpacked.bin` (Capstone 5). It only reads the known unpacked image.
