# CP slot 0: phase and magnitude selection in the voice fusion kernel

English | [Русский](cp0-voice-bin-kernels.ru.md) · [Upstream ratios and history gate](cp0-voice-nominal-math.md) · [Call PCM](call-audio.md)

The ordinary `ns_3mic_vpu` callback calls the local worker at `0x00206278` from `0x0020738c`. Its constructor's diagnostic names `ele_tm_fusion_v2_op_init`. This reconstructs the worker's **output stage** after the previously documented statistics, not its complete state machine or an observed audio response.

See also: [CP0 complex audio post-filter](cp0-complex-audio-gain.md).

See also: [CP0 voice fusion: two history ratios and one phase control](cp0-voice-fusion-history-control.md).

## Inputs and result

The call at `0x0020738c` passes the **alternate** spectrum in r2, the **base** spectrum from the module's +0x13c pointer in r3, and the destination from +0x140 as stack argument nine. The first spectrum, passed in r1, is used by the earlier statistics, not by the output-phase selection below. Each pair is two float32 values, real then imaginary (eight bytes). The worker context stores the pair count at +0; the constructor allocates two arrays of **8 × count** bytes and stores their pointers at +0x44 and +0x48 (`0x002061f4..0x00206216`).

## Reconstructed C-like output stage

For normal initialized buffers and finite values, this pseudocode starts at the output calculation. It omits earlier state updates and does not stand in for the firmware's complete floating-point implementation.

```c
// Pair { float re, im; }; names describe local roles, not physical channels.
float mag(Pair z) { return sqrtf(fmaf(z.re, z.re, z.im * z.im)); }
Pair norm(Pair z) {
    float d = mag(z) + 1e-7f;
    return (Pair){z.re / d, z.im / d};
}

if (!cfg_enabled) {
    // Observed copy code, for initialized lengths n >= 97.
    copy_pairs(out, alternate, 97);
    copy_pairs(out + 97, base + 97, n - 97);
} else {
    for (unsigned i = 0; i < n; ++i) norm_base[i] = norm(base[i]);
    for (unsigned i = 0; i < n; ++i) norm_alt[i]  = norm(alternate[i]);
    for (unsigned i = 0; i < n; ++i) {
        float m = mag(base[i]);
        Pair p = (control > 0.5f && i <= 96) ? norm_alt[i] : norm_base[i];
        out[i] = (Pair){m * p.re, m * p.im};
    }
}
```

The base spectrum always supplies magnitude on the calculation path. Exactly **0.5** is not enough to select the alternate phase, and index **96** is included in the alternate range while index **97** is not. The epsilon means the normalized value is not exactly a unit vector; neither path is evidence of exactly preserved signal magnitude or a particular acoustic frequency split. The copy path does not use this threshold, perform normalization, or run the phase-selection loop.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x00206294..0x0020629e` | Tests the first word of the parameter block reached through context +8. Zero branches to the copy path. |
| `0x002063f4`, `0x0020640c..0x00206448`, `0x0020645e..0x00206498` | Saves control at +0x40; two pair-stride loops divide the real and imaginary values by magnitude plus the same binary32 epsilon. |
| `0x002064de..0x00206504`, `0x002064ac..0x002064d8` | Computes magnitude from base, selects the normalized source with strict float `>` and unsigned index `<= 96`, then stores two real products at an eight-byte stride. |
| `0x00206598..0x002065be` | Copies the first `0x308 = 97 × 8` bytes from alternate and `(n − 97) × 8` bytes from base starting at that same byte offset. |

Both normalization loops load the already annotated epsilon word at unpacked offset `0x0236fc`. This is a behavior reconstruction, with **no new byte classifications or walker roots**. Reproduce with `python3 analysis/verify_cp0_voice_bin_kernels.py unpacked.bin` (Capstone 5). It only reads and disassembles the known image.
