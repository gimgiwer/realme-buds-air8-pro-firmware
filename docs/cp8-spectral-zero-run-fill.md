# CP slot 8: signed spectral fill before synthesis

English | [Русский](cp8-spectral-zero-run-fill.ru.md) · [Gain tables](cp8-data-map.md#decoder-workspace-initialization-and-scaling) · [Synthesis rotations](cp8-synthesis-rotations.md)

In **1.1.0.90** one ordinary CP8 spectral path can fill alternating positions of an internal run of zero words before the synthesis call. A retained 16-bit generator supplies the sign, not the magnitude. This documents local arithmetic on prepared working values. It does not interpret frame fields, prove that all decode calls take this branch, or measure audible output.

See also: [LHDC v5: Q20 spectral products and remaining samples](cp8-spectral-q20-products.md).

## Gain and scratch immediately before the fill

The scaling call at `0x00205858 → 0x00204628` passes the group-state block at decoder context `D+0x4c`, prepared table `D+0x9cc`, group selectors and the spectral word array. The scaling worker converts the selected table word to binary32, multiplies by `2^-20` or `2^-30` according to the selector's sign, and converts the result to a signed integer with 20 fractional bits (`0x00204672..0x00204692/0x0020477e..0x0020478a`). For a valid nominal group, it limits the interval to the provided positive end bound, then stores bits 20–51 of each signed 64-bit coefficient product in place (`0x00204688..0x002046a8/0x002046c4..0x00204704`). The one-to-three-word tail uses the same extraction. The pass that prepared the lookup table is [already described](cp8-data-map.md#decoder-workspace-initialization-and-scaling).

The fill's magnitude basis A is **separate from that Q20 product**. At `0x0020585c..0x00205860` it multiplies the binary32 scalar in `D+0x4c` by the scale already in s16, rounding to binary32. The usual cache read for the latter is `D+0x184+4u` at `0x002051b8..0x002051c0`, for a local selector u. The alternative sign is formed by floating negation at `0x0020587e`. The two signs are converted to signed words by truncation, not round-to-nearest or a PCM clipping step.

The spectral pointer comes from `D+0x998` (`0x00204b2c..0x00204b32`), set from workspace slot 9 in setup. That array is also the real intermediate U of the later [synthesis worker](cp8-synthesis-rotations.md), but not at the same time: the initial rotation reads the input before the post-FFT rotation writes U. The state halfword for sign selection is a different pointer, workspace slot 20; setup writes `0x607f` at `0x00204a16..0x00204a20` and the loop uses the same slot through `0x00204b20..0x00204b42`.

## Zero-run selection and sign

The code loads P from `D+0x24` and the scan end B from `D+0x17c`. With positive P, multiplying by `0x66666667` and using the shifted high half yields `floor(P/20)`, not P/10 (`0x00205864..0x00205874`). Let g start at that index. The checked loop requires `g < B−2` and starts its forward search two words earlier. At `0x0020588e..0x002058b4` it stops at the first nonzero stored word or at B. It tests `j > g+2` at `0x002058b6..0x002058bc`. Equality does not fill.

For a qualifying run, `0x00205a56..0x00205a82` updates the unsigned halfword with a multiply and add modulo 2¹⁶, then tests bit 15 of the **new** halfword. Each write advances the recurrence once. The addresses advance by two words (`0x00205a86`), and the stop test excludes `j−2` (`0x00205a88..0x00205a8a`). The parity arithmetic at `0x00205a8c..0x00205a9a` plus the common increment at `0x002058c0` resumes at `j+1+((j−g)&1)` after a fill; without a fill the ordinary path just increments g. The loop completes before the synthesis entry.

C-like reconstruction of that checked positive-count path, with A finite and convertible to signed 32-bit on either sign:

```c
// Positive P and B, g >= 2. A is binary32; conversion is signed truncation.
g = trunc_div(P, 20);
while (g < B - 2) {
    j = g - 2;
    while (j < B && x[j] == 0)
        ++j;
    if (j > g + 2) {
        for (i = g; i < j - 2; i += 2) {
            seed = (uint16_t)(12811u * seed + 16837u);
            x[i] = trunc_s32((seed & 0x8000u) ? -A : A);
        }
        g = j + 1 + ((j - g) & 1);
    } else {
        ++g;
    }
}
```

For a host-only example with **P=240**, **B=20**, A=2.75 and the initialized halfword, place the first nonzero word of the searched interval at index 19. The search starts at 10 and the loop fills only **12, 14 and 16**. Its updated halfwords are `0x353a`, `0xdf43`, `0xefa6`, so the written integers are **+2, −2 and −2**. It resumes at 21, beyond the loop bound B−2. With the same g and j=14 instead, equality with g+2 leaves both the word array and halfword unchanged on that iteration. These are synthetic inputs, not recorded spectra.

## Half-open byte evidence

The only new byte annotation is unpacked `[0x03e5ac,0x03e5b0)` (four bytes), the divide-by-20 multiplier `0x66666667` loaded at `0x00205868`. The neighboring word is not part of this claim. All cited instructions are reached by the existing static walk; there are no new entry points.

```sh
python3 -B analysis/verify_cp8_spectral_zero_run_fill.py unpacked.bin
```

The [checker](../analysis/verify_cp8_spectral_zero_run_fill.py) checks the pinned image, direct loads and arithmetic and executes only host examples.
