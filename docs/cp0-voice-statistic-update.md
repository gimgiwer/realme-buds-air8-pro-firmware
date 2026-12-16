# CP slot 0: two masked spectral statistic updates

English | [Русский](cp0-voice-statistic-update.ru.md) · [Noise-suppression ratios](cp0-voice-nominal-math.md) · [Next fusion stage](cp0-voice-bin-kernels.md)

In firmware **1.1.0.90**, the ordinary `ns_3mic_vpu` callback calls `0x00205fc0` at `0x00207352`, before the separate fusion worker. This reconstructs the intermediate worker's two statistic updates, not the subsequent calculation that consumes the updated rows.

See also: [CP0 local voice analysis arithmetic](cp0-voice-analysis-arithmetic.md).

See also: [CP0 reference spectra and residual selection](cp0-cross-spectrum-cancellation.md).

See also: [CP0 adaptation of two level estimates](cp0-anf-dual-level-adaptation.md).

## Two records for each complex bin

The callback passes two complex spectra in r1/r2, the scalar mask from module +0x124 in r3, and an output pointer from module +0x13c as the fifth argument. The worker's context has the count at +0, pointers to statistic arrays A and B at +4 and +8, and a parameter-block pointer at +0xc. Each input complex pair is eight bytes; each statistic row is four binary32 values (**16 bytes**). In both arrays the slots are ordered **power of X, power of Y, real cross term, imaginary cross term**, where the cross term is `X × conj(Y)`.

## Reconstructed C-like update

The pseudocode describes initialized buffers and ordinary finite values. Parameter names are local descriptions: `threshold0` and `threshold1` are read at parameter offsets +4 and +8, while `factor0` and `factor1` are at +0xc and +0x10. No value is inferred from the configuration payload.

```c
if (!enabled) {
    copy_pairs(output, X, n);   // n complex pairs, 8 bytes each
} else {
    for (unsigned i = 0; i < n; ++i) {
        float xr = X[i].re, xi = X[i].im;
        float yr = Y[i].re, yi = Y[i].im;
        float obs[4] = {
            fmaf(xr, xr, xi * xi), fmaf(yr, yr, yi * yi),
            fmaf(yr, xr, yi * xi), fmaf(yr, xi, -(xr * yi))
        };
        float a = (mask[i] < threshold0) ? (1.0f - factor0) : 0.0f;
        float b = (mask[i] > threshold1) ? (1.0f - factor1) : 0.001f;
        for (unsigned k = 0; k < 4; ++k)
            A[i][k] = fmaf(A[i][k], factor0, obs[k] * a);
        for (unsigned k = 0; k < 4; ++k)
            B[i][k] = fmaf(B[i][k], factor1, obs[k] * b);
        // The helper then uses both new rows to calculate its output pair.
    }
}
```

Equality is deliberately asymmetric: at the first threshold the new observation contributes **zero**, but the old row is still multiplied by `factor0`. At the second threshold the new observation still contributes with weight **0.001f**; it is not gated to zero. For example, with `X=(2,1)`, `Y=(1,−1)` the observation row is **(5, 2, 1, 3)**. If A starts at (4, 8, −2, 2) with factor 0.75, a mask equal to its threshold gives **(3, 6, −1.5, 1.5)**. These are sample arithmetic values, not measurements.

## Machine witnesses

| Addresses | Verified operation |
| --- | --- |
| `0x0020733a..0x00207352`, `0x00205fc6`, `0x00205fe6..0x0020602a` | Call arguments, bin count, both state pointers and parameter fields. The mask end pointer is its base plus four bytes times the count. |
| `0x0020604e..0x00206092` | Two magnitude squares and the real/imaginary cross terms. Input pairs advance by eight bytes, statistic rows by 16. |
| `0x00206052..0x002060ba` | Strict lower-than test for A, then multiply observation and fused accumulate with old A. |
| `0x00206064`, `0x002060be..0x00206118` | Strict greater-than test for B, 0.001f on the other branch, then the four independent B stores. |
| `0x00205ff4`, `0x002061b2..0x002061c0` | Disabled branch copies the first spectrum by tail-calling the local copy helper with count multiplied by eight. |

The binary32 zero and 0.001f words in this pass were [already classified](cp0-voice-nominal-math.md). No new byte classifications or walker roots were added. Reproduce with `python3 analysis/verify_cp0_voice_statistic_update.py unpacked.bin` (Capstone 5). It only reads and disassembles the known unpacked image.
