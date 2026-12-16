# XIP: table-driven mixing of stereo PCM lanes

English | [Русский](xip-spatial-lane-transition.ru.md) · [A2DP spatial PCM path](spatial-audio.md) · [Playback gain](audio-gain.md)

The local PCM processor at `0x0c0df690` has two copies of a word-pair mixing loop. An in-place pass combines each lane with its neighbor and applies a separate scale to each output. This pass identifies the tables and the arithmetic; it does not establish how a listening mode selects a table index.

## When the loops run

The stored rate at context +0x60 splits the path at 48,000: higher values reach the gate at `0x0c0dfb4e`, and values at or below it reach the gate at `0x0c0dfc14`. Both require the context mode at +0xa0 to equal 1, the signed index at +0x214 to be positive, and the pair count to be nonzero. The processor makes that count by shifting its third argument right by one. The initializer clears the word at +0x214 as part of the paired store at `0x0c0df3be`. Zero therefore does not select table entry zero on these paths. No upper clamp or increment of the table index appears in the two loops; this analysis models valid table entries only and does not identify a runtime index update.

## Reconstructed arithmetic

The input words are signed, converted individually to binary32. Each lane first gets a cross term through a separate multiply. A fused multiply-add then adds the original lane's direct contribution. The last multiply applies the lane's own output scale before signed conversion toward zero. `trunc_s32` represents the conversion on finite values in the signed 32-bit range. The first pair uses the index loaded for the gate, and subsequent pairs reread the same field. Both input words for a pair are loaded before either is overwritten.

```c
// A, B, C, D are the four float32 rows. Each PCM pair is two int32 words.
unsigned pairs = word_count >> 1;
int i = ctx->mix_index;
if (ctx->mode == 1 && i > 0 && pairs != 0) {
    for (unsigned j = 0; j < pairs; ++j) {
        float x0 = (float)pcm[j][0];
        float x1 = (float)pcm[j][1];
        float mixed0 = fmaf(D[i], x0, B[i] * x1);
        float mixed1 = fmaf(D[i], x1, B[i] * x0);
        pcm[j][0] = trunc_s32(A[i] * mixed0);
        pcm[j][1] = trunc_s32(C[i] * mixed1);
        if (j + 1 < pairs)
            i = ctx->mix_index;
    }
}
```

The two loops write the results directly as signed words; they do not apply a 24-bit saturation at these stores. A later output conversion includes a separate `SSAT` at `0x0c0df730`. Lane numbers here describe the order of the stored words, not the physical earbuds.

## Table layout

| Row | Half-open unpacked range | Use |
| --- | --- | --- |
| A | `[0x203ee8, 0x204008)` | Scale for output lane 0. |
| B | `[0x204008, 0x204128)` | Cross term, applied to the other lane. |
| C | `[0x204128, 0x204248)` | Scale for output lane 1. |
| D | `[0x204248, 0x204368)` | Direct term, applied to the lane being written. |

Each row holds 72 binary32 words. Row B rises from 0 to 1 at index 36 and descends afterward; B and D add to within 0.0000004 of 1 in the stored tables. At index 36, D is small but not zero (raw word `0x25d7fff6`), and both output scales are about 0.6. A and C are close to reflected copies with index zero left fixed, but their raw bits are not interchangeable. The two PC-relative pointer groups, `[0x0c7b88, 0x0c7b98)` and `[0x0c7d70, 0x0c7d80)`, each contain the same four data-alias addresses in A/B/C/D order.

For synthetic input words (400, −100) at index 18, the stored pair is (150, 0), using cross and direct terms of 0.5 and a near-zero C scale. For (17, −11) at index 36, the stored pair is (−6, 10). These examples use the stored coefficients and are not device measurements.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x0c0df3ba..0x0c0df3be`, `0x0c0df6a0..0x0c0df6c6` | Zero-initialized index, word-pair count and the first rate and mode decisions. |
| `0x0c0df766..0x0c0df768`, `0x0c0dfb4e..0x0c0dfb6c`, `0x0c0dfc14..0x0c0dfc32` | Each path gates on the index and count, then reads all four pointers from its literal pool. |
| `0x0c0dfb98..0x0c0dfc08`, `0x0c0dfc38..0x0c0dfca8` | Matching pair loops: four binary32 loads, separate cross multiplies, fused sums, independent output scales and ordered stores. |

The four rows and two pointer groups add 1,184 typed bytes. The [RAM2 veneer](spatial-audio.md) also supplies the walker with the stereo processor entry at `0x0c0df690`. Run `python3 -B analysis/verify_xip_spatial_lane_transition.py unpacked.bin` with Capstone 5. The verifier only reads the pinned image.
