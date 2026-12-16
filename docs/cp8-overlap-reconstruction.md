# CP slot 8: reconstructed LHDC v5 windowed overlap

English | [Русский](cp8-overlap-reconstruction.ru.md) · [Synthesis and fixed-point FFT](cp8-dsp-code.md) · [Subsequent PCM conversion](cp8-local-audio-math.md)

The ordinary synthesis call at `0x002058d6` passes 1 as its third argument. This selects the windowed branch of `0x002073a0` at `0x00207abe..0x00207ac2`. On this path, the worker combines old history with the current transform at the start of the output, copies the rest directly, then saves a different transform slice as history for the next call.

See also: [LHDC v5 alternate local overlap path](cp8-synthesis-overlap-alternative.md).

See also: [CP8 synthesis window coefficients](cp8-window-coefficient-quantization.md).

## Inputs and exact slices

These are local state fields. P is the output word count at `+8`, W is the overlap length at `+4`, and L is the starting scratch index at `+0x10`. For the positive setup lengths, `P = floor(N/2)` and `L = floor(N/4) − floor(W/2)` from the constructor at `0x00207040`. The reconstruction covers the ordinary `0 < W ≤ P` branch with separate working arrays, not the disabled-window path.

| Name | Source in the checked path |
| --- | --- |
| `out` | Synthesis second argument, saved at `0x002073c2` |
| `t` | First pointer in the scratch record referenced by state `+0x28`, loaded at `0x002073aa..0x002073b2` |
| `hist` | Pointer obtained through the slot referenced by state `+0x24`, loaded at `0x002073b4..0x002073bc` |
| `win` | Window pointer in state `+0x20`, loaded at `0x002073c8` |

## Checked C-like reconstruction

```c
void finish(int32_t *out, const int32_t *t, int32_t *hist,
            const int32_t *win, unsigned P, unsigned W, unsigned L) {
    for (unsigned i = 0; i < W; ++i) {
        int64_t old_term = (int64_t)hist[i] * win[W - 1 - i];
        int64_t new_term = (int64_t)t[L + i] * win[i];
        uint64_t acc = (uint64_t)old_term + (uint64_t)new_term;
        out[i] = s32_bits((uint32_t)(acc >> 31));
    }
    for (unsigned i = W; i < P; ++i)
        out[i] = t[L + i];
    for (unsigned i = 0; i < W; ++i)
        hist[i] = t[L + P + i];
}
```

`s32_bits` reinterprets the low 32-bit pattern as signed. The two products are signed, then summed modulo 2⁶⁴, and only bits 31–62 of that **sum** are retained. The first four-word group begins at `0x00207b08`; its scalar tail begins at `0x00207bde`. The worker does not shift each term separately and does not add a rounding bias or saturate this sum. The window is read backwards for old history and forwards for the current transform.

The count at `0x00207c52..0x00207c60` is `P−W`. That suffix is copied unchanged, with paired-word and scalar copy paths. The subsequent history refresh starts at `0x00207cf0`, takes exactly W words, and reads from the independent pointer formed at `0x002073ec..0x002073f4` for `t + L + P`. The next history is therefore **not** a copy of the just-written overlap portion of the output.

**Reproduce:** `python3 -B analysis/verify_cp8_overlap_reconstruction.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_cp8_overlap_reconstruction.py) checks the digest, inputs, bit extraction and copy boundaries without executing the firmware. No byte-map annotations or roots are added.
