# CP slot 0: two complex-bin gain paths after voice fusion

English | [Русский](cp0-complex-audio-gain.ru.md) · [Fusion kernel](cp0-voice-bin-kernels.md) · [Call PCM](call-audio.md)

In firmware **1.1.0.90**, the ordinary `ns_3mic_vpu` callback calls its downstream worker at `0x00206938` from `0x002073ac`. This reconstructs the worker's final gain and mix loops. It does not reconstruct the upstream state that produces its shaping arrays or claim a measured audio response.

See also: [CP0 local voice statistics](cp0-voice-statistic-update.md).

See also: [CP0 scalar output and optional complex phase](cp0-complex-phase-restoration.md).

## Input and output roles

The callback has already run the fusion worker and computed its last, capped ratio array. The new call passes the local **reference spectrum** in r1, the **fused spectrum** from module +0x140 in r2, the **ratio mask** from module +0x124 in r3, and an output pointer on the stack. Each spectrum contains real/imaginary float32 pairs, eight bytes per bin; the mask contains one float32 per bin. “Reference” names the operand in this calculation, not a physical reference input.

## Reconstructed C-like tail

For ordinary finite spectra and positive finite mask values where the local log/exp results are finite, the enabled branch first builds one mix coefficient per bin. The three arrays here are already prepared by the worker: `shape` at context +0x2c, `curve` at +0x3c, and `reference_gain` at +0x28. The output count comes from the context's first word.

```c
// Pair { float re, im; }; arrays indexed over n complex bins.
if (!enabled) {
    for (unsigned i = 0; i < n; ++i) {
        out[i].re = fused[i].re * mask[i];
        out[i].im = fused[i].im * mask[i];
    }
} else {
    for (unsigned i = 0; i < n; ++i) {
        float shaped = local_exp(local_log(mask[i]) * shape[i]);
        w[i] = curve[i] * shaped;
    }
    for (unsigned i = 0; i < n; ++i) {
        float ref = (1.0f - w[i]) * reference_gain[i];
        out[i].re = fmaf(fused[i].re, w[i], ref * reference[i].re);
        out[i].im = fmaf(fused[i].im, w[i], ref * reference[i].im);
    }
}
```

The two local routines implement log and exp forms, so the first expression is algebraically `curve[i] × mask[i]^shape[i]` on the stated domain. The firmware does **not** make a single power call there; writing that algebraic form alone would hide the separate binary32 operations. The mix loop does not clamp its coefficient to [0, 1]; this does not assert what range the earlier stages produce. The disabled branch still multiplies the fused pair by the mask: it does not return the pair unchanged in general.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x00207398..0x002073ac`, `0x00206942..0x00206974` | Call arguments, first-word bin count, and branch on the first word of the parameter block reached through +0x64. |
| `0x00206f7c..0x00206fae` | Loads the mask, calls the logarithm and exponential veneers with the shape multiply between them, multiplies by the curve and stores the result into the array at +0x40. |
| `0x002081d0` → `0x002ba83c` → `0x002b9c60` and `0x002081cc` → `0x002b9e60` → `0x002b9edc` | The first core splits mantissa and exponent and uses a split ln(2). The second reduces its argument with 1/ln(2) and the same split ln(2) before evaluating the exponential form. These are local code identifications, not a library/version attribution. |
| `0x00206fb0..0x00207010` | Per component, forms the complement and reference gain product, then accumulates the fused term with `VFMA.F32`. The two complex pointers and destination advance by eight bytes. |
| `0x00207036..0x0020706e` | Without that branch's weight calculation, multiplies each fused pair by one mask value and writes both components. |

For a synthetic mix with `reference=(2,4)`, `fused=(8,−4)`, `reference_gain=0.5`, and prepared `w=0.25`, the result is **(2.75, 0.5)**. With the enabled branch off and `mask=0.25`, the result is **(2, −1)**. These are numerical examples of the pseudocode, not observations of the device.

No new byte classifications or walker roots were added. Reproduce with `python3 analysis/verify_cp0_complex_audio_gain.py unpacked.bin` (Capstone 5). It only reads and disassembles the known unpacked image.
