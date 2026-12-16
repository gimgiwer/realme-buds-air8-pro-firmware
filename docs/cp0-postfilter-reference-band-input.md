# CP0 Post-Filter: Reference Spectrum to Four Band Gains

English | [Русский](cp0-postfilter-reference-band-input.ru.md) · [Band state update](cp0-ratio-smoothing.md) · [Setup scalar maps](cp0-voice-setup-scalar-maps.md) · [Next interpolation stage](cp0-band-gain-interpolation.md)

Stock **1.1.0.90**. On the enabled local post-filter path, the input to the band RMS calculations is **not** the raw fused spectrum. The worker first computes a scaled magnitude from each pair of the separate reference spectrum. “Reference” identifies this operand; the code here does not identify a microphone or assign physical units.

See also: [CP0 postfilter: reusing the reference buffer for power](cp0-postfilter-fused-power-workspace.md).

See also: [CP0 postfilter: stock gain inputs and band centers](cp0-postfilter-stock-gain-maps.md).

## From complex pairs to the local bin vector

The call at `0x002073ac` passes the reference in r1, the fused spectrum in r2, and the mask in r3. At `0x00206942` the worker saves r1 at stack +`0x14`; the mask is saved separately at +`0x0c`. When the first word of the parameter record pointed to by C+`0x64` is nonzero, the worker takes the enabled path. Here C is the post-filter context and N is its first word.

For finite normal inputs with N greater than one, `0x00206978..0x00206988` computes the reciprocal of the binary32 conversion of N−1 **once**. Then `0x0020699a..0x002069c8` advances the reference pointer by 8 and the destination by 4 bytes per bin, writing exactly **N** binary32 words through C+`0x1c`. The real component is read at the lower address. The imaginary square is rounded before the fused addition of the real square; nonnegative finite results use `VSQRT.F32` at `0x002081e6`. The reciprocal multiplies the magnitude **after** the square root. This is not a square root of mean power or an average over bins.

```c
float q = b32(1 / b32(N - 1));
for (unsigned j = 0; j < N; ++j) {
    float power = fma32(ref[j].re, ref[j].re, b32(ref[j].im * ref[j].im));
    V[j] = b32(sqrt32(power) * q);
}
```

The two passes starting at `0x00206a66` and `0x00206a92` now read the **same** V. The first forms RMS of V for each inclusive band and writes through C+`0x30`. The second subtracts the **separate** mask from one, multiplies by V and forms RMS of those weighted values, writing through C+`0x34`. The mask is not applied in the initial magnitude loop. The [state update](cp0-ratio-smoothing.md) uses these measured arrays and the [mapped cap and numerator words](cp0-voice-setup-scalar-maps.md), then passes the four stack values at +`0x28..0x34` to `0x002065d8` through the call at `0x00206c4c`. That call passes the per-bin output pointer from C+`0x28`; this check stops at the interpolation input.

## One joined host fixture

Use N=5, synthetic rate word 16000, and synthetic edges 2000, 4000, 6000. The grid step is 2000; both ends of each range **[0,1]**, **[1,2]**, **[2,3]**, **[3,4]** are used. Synthetic reference pairs are **[(3,4), (1,0), (0,2), (0,3), (6,8)]** and the separate mask is **[0,0,1,1,0]**. From the prior setup formula, synthetic cap operands **[-20,0,20,40]** and the reverse order for numerators give the two distinct banks; only the four exact power-helper branches are used. The starting held state is **[0.5,0.25,1,0.75]**. The epsilon, threshold, feed and hold words are already known local literals.

The first pair has magnitude 5 and writes **1.25**. Moving the reciprocal inside the square root would write **2.5**, so these two operation orders are observable even in an exact fixture.

| Host stage | Finite binary32 words in address order |
| --- | --- |
| Derived V | `0x3fa00000 0x3e800000 0x3f000000 0x3f400000 0x40200000` |
| Unweighted RMS A | `0x3f66c15a 0x3eca62c2 0x3f232b2b 0x3fec3cb7` |
| Weighted RMS B | `0x3f66c15a 0x3e3504f3 0x00000000 0x3fe24630` |
| Gate B/(A+eps) | `0x3f800000 0x3ee4f92e 0x00000000 0x3f75341b` |
| Latest state S | `0x3f052344 0x3e800000 0x3f800000 0x3f4d0705` |
| Four words at the interpolation input | `0x3dcccccd 0x3f800000 0x3f800000 0x3dffb74f` |

Only bands 0 and 3 write state, so the fourth takes the out-of-line branch at `0x0020701c`. Using the **old** fourth state for the cap calculation would give `0x3e088889`, not `0x3dffb74f`. The example uses synthetic inputs and no stock parameter records, device behavior or firmware execution.

No new data annotations or entry points. Run the [read-only verifier](../analysis/verify_cp0_postfilter_reference_band_input.py):

```sh
python3 analysis/verify_cp0_postfilter_reference_band_input.py unpacked.bin
```
