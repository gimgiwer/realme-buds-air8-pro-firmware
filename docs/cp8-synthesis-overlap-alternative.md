# CP slot 8: reconstructed zero-argument synthesis tail

English | [Русский](cp8-synthesis-overlap-alternative.ru.md) · [Windowed overlap](cp8-overlap-reconstruction.md) · [PCM conversion](cp8-local-audio-math.md)

The local synthesis worker `0x002073a0` has a second output branch. At `0x00207ac2`, a zero third argument selects `0x00207d9e`. This branch **does not write the first W output words**. It copies a suffix from the transform buffer, then updates history. The checked ordinary caller at `0x002058d6` passes 1 and takes the windowed branch; the zero branch is present in the image, not shown to run on the product.

## Checked C-like reconstruction

For the ordinary separate buffers, `out` is the output pointer, `t` is the base of transform scratch, and `hist` is the retained history buffer. P is the output count from state `+8`, W is the overlap count from `+4`, and L is the starting scratch index from `+0x10`, using the [same state layout as the windowed path](cp8-overlap-reconstruction.md).

```c
void finish_without_mix(int32_t *out, const int32_t *t, int32_t *hist,
                        unsigned P, unsigned W, unsigned L) {
    for (unsigned i = W; i < P; ++i)
        out[i] = t[L + i];
    for (unsigned i = 0; i < W; ++i)
        hist[i] = t[L + P + i];
}
```

The test at `0x00207da0..0x00207da6` skips output copying when `P ≤ W`. Otherwise the setup at `0x00207da8..0x00207dc8` forms source `t + L + W` and destination `out + W`. The paired copy at `0x00207de2..0x00207dee` can run for a suffix longer than 12 words with both addresses eight-byte aligned and the local pointer check satisfied. Its odd final word uses the same source-to-destination offset at `0x00207dfa..0x00207e02`. The scalar fallback at `0x00207f18..0x00207f34` has the same span. Neither copy multiplies, clips, or clears an output word.

Both routes meet the shared history update at `0x00207cf4`. It copies W words into `hist` from the saved pointer `t + L + P`, which was formed at `0x002073ec..0x002073f4`. In particular, if `P = W`, the branch writes history without writing output. “Unchanged prefix” describes this branch relative to its entry only; it does not mean silence or prove what was in the buffer before the synthesis worker ran.

**Reproduce:** `python3 -B analysis/verify_cp8_synthesis_overlap_alternative.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_cp8_synthesis_overlap_alternative.py) verifies the digest, branch, source/destination arithmetic and copy bounds without running the firmware. No byte-map annotations or roots are added.
