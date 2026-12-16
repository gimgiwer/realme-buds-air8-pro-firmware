# CP slot 0: a voice transfer estimate and the conjugate subtraction

English | [Русский](cp0-voice-analysis-arithmetic.ru.md) · [Beamformer control](cp0-voice-filter-literals.md) · [Call PCM](call-audio.md)

In firmware **1.1.0.90**, the ordinary `bf_3mic_vpu` callback calls its local ANF worker at `0x00204b2c` from `0x002057a2`. One processing branch builds a per-bin complex coefficient and a separate real score, then subtracts a predicted complex contribution. These are local spectral operations, not a reconstruction of physical microphone channels or an observed response.

See also: [CP0 spectral means and residual restore](cp0-local-spectral-reduction.md).

## Row layout and two different normalizations

At `0x00204d78..0x00204d84` the caller passes the two spectra to the statistic updater with its operands ordered **reference R first, target T second**. The update has four binary32 fields in each 16-byte row: power of R, power of T, real cross term and imaginary cross term. The observation used for its cross term has the sign of `R × conj(T)`, not `T × conj(R)`. Here “reference” and “target” are names for this caller's operands.

The following pseudocode covers the finite arithmetic of the traced helpers, beginning with their prepared statistic rows. It retains the separate reciprocal and multiplies. The real score is written to its own array and does not replace the complex coefficient.

```c
// Row: float p_ref, p_target, cr, ci. Pair: float re, im.
const float eps = 1e-30f;
for (unsigned i = 0; i < n; ++i) {
    float inv = 1.0f / (row[i].p_ref + eps);
    h[i] = (Pair){row[i].cr * inv, row[i].ci * inv};
}

for (unsigned i = 0; i < score_count; ++i) {
    float den = fmaf(row[i].p_ref, row[i].p_target, eps);
    float num = fmaf(row[i].cr, row[i].cr, row[i].ci * row[i].ci);
    score[i] = (1.0f / den) * num;
}

for (unsigned i = 0; i < n; ++i) {
    float pred_re = fmaf(R[i].re, h[i].re, R[i].im * h[i].im);
    float pred_im = fmaf(R[i].im, h[i].re, -(R[i].re * h[i].im));
    residual[i] = (Pair){T[i].re - pred_re, T[i].im - pred_im};
}
```

The complex helper does **not** negate the stored imaginary component. Conjugation happens in the subsequent multiplication, which computes **`R × conj(h)`**, with the minus sign in its imaginary term. A synthetic row `(4, 8, 4, −4)` for `R=(2,0)` and `T=(2,2)` gives `h=(1,−1)`, score 1 and residual (0,0) in this arithmetic. Using `R × h` instead would leave a nonzero imaginary residual. This example tests the sign, not acoustic cancellation.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x0020578e..0x002057a2`, `0x00204d78..0x00204d84`, `0x00203034..0x002030ac` | Ordinary beamformer call; reference/target argument order; two magnitude squares and the signed cross terms in the statistic row. |
| `0x00204d88..0x00204d8e`, `0x002030b4..0x002030ee` | One reciprocal of reference power plus epsilon per row, applied to the two cross components. The caller saves these pairs through its +0x5c pointer. |
| `0x00204d92..0x00204d98`, `0x00203102..0x00203132` | Separate normalized score uses both powers and writes one float per row. This call uses **36 rows**; the separate call at `0x00204c64` uses **33**. Neither count specifies a frequency in hertz. |
| `0x00204da2..0x00204df8` | The complex estimate is multiplied with conjugation and subtracted from the target. Each spectrum advances by eight bytes per bin. |

Two half-open file ranges identify the separate PC-loaded binary32 epsilon words: **`[0x020218, 0x02021c)`** (`cp0-anf-transfer-epsilon`, load `0x002030b6`) and **`[0x020260, 0x020264)`** (`cp0-anf-cross-score-epsilon`, load `0x002030f6`). This adds eight typed literal bytes without new walker roots. Reproduce with `python3 analysis/verify_cp0_voice_analysis_arithmetic.py unpacked.bin` (Capstone 5). It only reads and disassembles the known image.
