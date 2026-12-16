# CP slot 8: synthesis rotations and real-scratch expansion

English | [Русский](cp8-synthesis-rotations.ru.md) · [Synthesis and fixed-point FFT](cp8-dsp-code.md) · [Output overlap](cp8-overlap-reconstruction.md)

In **1.1.0.90** the CP8 synthesis worker first rotates two interleaved views of one signed-word input into **R complex pairs**. After the transform it multiplies both components by R, rotates them back into a **P-word** real intermediate, and expands that intermediate to **N words** for the overlap stage. This is static local DSP, not a reconstruction of decoder input fields or evidence of any negotiated mode.

See also: [LHDC v5 spectral gap filling](cp8-spectral-zero-run-fill.md).

See also: [LHDC v5 five-way input scaling and rounding](cp8-radix5-input-normalization.md).

## Buffers and admitted sizes

The ordinary call at `0x002058d6` enters `0x002073a0`. Use the positive checked transform lengths **R=120, 240 or 480** (dispatch at `0x00201944..0x0020195a`), with `P=2R` and `N=4R` from state +8 and +0x0c (`0x002070ac..0x002070c0`). All three R are multiples of four, so the corresponding four-at-a-time loops do not need a remainder. The reconstruction below traces the working buffers along this route, including one intentional reuse of storage.

| Symbol | Role and witness |
| --- | --- |
| `x` | Input signed-word vector in r1; index zero and index P−1 established by `0x002073a0/0x002073fe`. |
| `pre`, `post` | Separate coefficient arrays at state +0x18 and +0x1c, read at `0x002073ce/0x00207642`. Each has two consecutive words per index, called c and s below. Their generation is covered in the [synthesis overview](cp8-dsp-code.md#rotations-window-and-overlap). |
| `T,V,Z,U` | The four pointers at byte offsets 0, 4, 8 and 12 of the workspace record pointed to by state +0x28 (`0x002073aa..0x002073c6`). T is the expanded scratch, V the FFT input pairs, Z the FFT output pairs, U the real intermediate. |

The setup at `0x0020489a..0x002048ca` writes workspace slots 8, 6, 7 and 9 to decoder record +0x98c in T,V,Z,U order, and `0x002049ee..0x002049fe` passes that record to the synthesis constructor. The allocator at `0x00208b98/0x00208b9e/0x00208bb0/0x00208bb2` assigns Z a displaced address and explicitly stores the **same base** in slots 6 and 8. T therefore reuses V's storage **after** the FFT; these are not four independently allocated arrays.

## Fixed-point path before overlap

For pair k, the pre-rotation reads `x[2k]` forward and `x[P−1−2k]` backward (`0x00207428..0x0020743e`). It forms the real **difference** and imaginary **sum** in signed-product arithmetic, then writes the real word followed by the imaginary word at `0x0020745e/0x00207462` (the imaginary store executes first). `Q` below selects bits 31–62 of a 64-bit bit pattern. Each product is signed; adding or subtracting the products wraps as unsigned 64-bit word arithmetic. There is no separate per-product shift or saturation.

The FFT call at `0x00207608..0x00207610` receives V and Z as different pointers. The next loop, `0x00207620..0x0020763c`, multiplies **both** Z words for all R pairs by R, writing their low 32 bits back before the next rotation. This is a local working scale, not a volume factor on emitted PCM. At `0x00207678..0x002076b0` the real result goes to alternating forward positions of U, and the imaginary sum is **negated in 64 bits before** extracting the signed result word for alternating backward positions. Negating the extracted imaginary word instead would lose the carry dependence on the discarded low bits.

The later loops copy the upper half of U forward into T and write three signed-word negations in distinct orders: upper half reversed, lower half reversed, lower half forward. These operations are visible in the bulk or scalar loads at `0x002078ba/0x00207e98` and the three negating loops beginning `0x0020791e/0x002079c0/0x00207a50`. The latter store plain low-word negations: `0x80000000` stays `0x80000000`, without saturating. Only **after** this scratch construction does `0x00207abe..0x00207ac2` branch to the checked [windowed](cp8-overlap-reconstruction.md) or [alternate](cp8-synthesis-overlap-alternative.md) writeout. The third argument changes the writeout, not these rotations.

C-like reconstruction with unsigned wrap for the bit patterns:

```c
// s32 reinterprets the low 32 bits as signed; m64 returns signed product bits.
for (k = 0; k < R; ++k) {
    a = x[2*k];
    b = x[P-1-2*k];
    V[k].re = Q(m64(a, pre[k].c) - m64(b, pre[k].s));
    V[k].im = Q(m64(a, pre[k].s) + m64(b, pre[k].c));
}
FFT(V, Z);
for (k = 0; k < R; ++k) {
    a = s32((uint32_t)Z[k].re * (uint32_t)R);
    b = s32((uint32_t)Z[k].im * (uint32_t)R);
    U[2*k]     = Q(m64(a, post[k].c) - m64(b, post[k].s));
    U[P-1-2*k] = Q(0u - (m64(a, post[k].s) + m64(b, post[k].c)));
}
for (k = 0; k < R; ++k) {
    T[k]     = U[R+k];
    T[R+k]   = neg32(U[P-1-k]);
    T[P+k]   = neg32(U[R-1-k]);
    T[P+R+k] = neg32(U[k]);
}
```

For a host-only example, let the FFT output pair be (1,0) and R=120. Let the post-rotation c be `0x40000000` and s be `0x20000001`. The normalized pair is (120,0); the forward word is **60**, and the backward word is **−31**. Extracting the positive imaginary word before negation would instead give −30. Separately, multiplying signed word `0x40000000` by 120 leaves a low word of zero, demonstrating wrap rather than clipping. These synthetic values are not stock coefficient measurements.

All cited entry and arithmetic sites were already classified as Thumb candidates in this overlay. No extra entry point or byte range is added here. The [checker](../analysis/verify_cp8_synthesis_rotations.py) pins the stock image and witnesses the fixed-point operations and synthetic layouts without executing firmware.

```sh
python3 -B analysis/verify_cp8_synthesis_rotations.py unpacked.bin
```
