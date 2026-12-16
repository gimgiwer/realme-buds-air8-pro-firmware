# Main XIP: integer-factor FIR coefficient banks

English | [Русский](xip-dsp-coefficient-banks.ru.md) · [Upper SRAM FIR workers](upper-ram-audio.md) · [ANC-assist initializer](init-peripheral-tail.md)

The main firmware contains four mirrored binary32 FIR banks and eight 16-byte descriptors. One interpolation and one decimation descriptor share each bank. The constructor at `0x0c0ddfc4` reads a selected descriptor, copies and scales its coefficients, and passes the working copy to an initializer in upper SRAM. These filters are separate from the spatial FIR and the adjacent transition curves.

See also: [ANC-assist FIR processing and history](xip-assist-fir-processing.md).

## Banks and selector order

The coefficient pointer in each descriptor uses the flash data alias; subtract `0x2c018000` to get its unpacked file offset. Every tap has the exact same binary32 word as its opposite tap. Both middle taps are therefore equal in all four even-length banks.

| File span | Flash data VA | Factor | Taps | Sum of stored taps, approx. |
| --- | --- | ---: | ---: | ---: |
| `[0x203a28, 0x203aa8)` | `0x2c21ba28` | 2 | 32 | 0.952148 |
| `[0x203aa8, 0x203b68)` | `0x2c21baa8` | 3 | 48 | 0.952208 |
| `[0x203b68, 0x203ce8)` | `0x2c21bb68` | 6 | 96 | 0.952208 |
| `[0x203ce8, 0x203e68)` | `0x2c21bce8` | 4 | 96 | 1.008484 |

The descriptors occupy `[0x203e68, 0x203ee8)`. Each is four little-endian words: direction, factor, tap count, and coefficient pointer. The first four physical rows are interpolation (direction 1), then the four decimation rows (direction 0). Both groups use factor order 2, 3, 6, 4. The eight-word selector table at `[0x23eed0, 0x23eef0)` initializes `0x200c8f4c`; its logical order differs from storage order.

| Index | Descriptor data VA | Direction | Factor | Taps |
| ---: | --- | --- | ---: | ---: |
| 0 | `0x2c21be68` | Interpolate | 2 | 32 |
| 1 | `0x2c21bea8` | Decimate | 2 | 32 |
| 2 | `0x2c21be78` | Interpolate | 3 | 48 |
| 3 | `0x2c21beb8` | Decimate | 3 | 48 |
| 4 | `0x2c21bec8` | Decimate | 6 | 96 |
| 5 | `0x2c21be88` | Interpolate | 6 | 96 |
| 6 | `0x2c21bed8` | Decimate | 4 | 96 |
| 7 | `0x2c21be98` | Interpolate | 4 | 96 |

## Coefficient and state preparation

The load at `0x0c0ddfda` gets the table address and the read at `0x0c0ddfde` indexes it with a four-byte stride. The constructor tests the direction byte at `0x0c0de004`, allocates tap storage from the descriptor count at `0x0c0ddfee`, and takes the source pointer from descriptor offset `0x0c`. Both scaling loops load the same binary32 constant at `0x0c0de150`: word `0x3f7851ec`, about 0.97. At `0x0c0de016..0x0c0de036` the nonzero-direction loop converts the factor to binary32, multiplies it by the tap, then multiplies by the constant. At `0x0c0de0b6..0x0c0de0ce` the zero-direction loop uses one multiply by the constant. Both write a separate destination array.

The following models the coefficient copy and the relevant initializer arithmetic for the stored descriptors and ordinary positive block lengths. The two multiplies on the interpolation path are distinct binary32 operations. The state sizes are in float-sized words; the initializers clear four bytes per word on success.

```c
bool interpolation = (uint8_t)desc.direction != 0;
for (unsigned i = 0; i < desc.tap_count; ++i) {
    float x = desc.taps[i];
    if (interpolation)
        x = f32((float)desc.factor * x);
    work[i] = f32(x * 0.97f);
}

if (interpolation) {
    if (desc.tap_count % desc.factor != 0)
        return INIT_REJECT;
    phase_length = desc.tap_count / desc.factor;
    state_words = phase_length + block_length - 1;
    output_words = block_length * desc.factor;
} else {
    if (block_length % desc.factor != 0)
        return INIT_REJECT;
    state_words = desc.tap_count + block_length - 1;
    output_words = block_length / desc.factor;
}
```

Order matters at binary32 precision. For the first factor-3 tap, `0xba9bf9c6`, the checked order produces `0xbb62f1d2` in the interpolation copy. Applying the scalar before the factor would produce `0xbb62f1d3`. The decimation copy produces `0xba974be2`.

The constructor stores the per-block output word count at `0x0c0de04e` or `0x0c0de0e6`. The two initializer calls are `0x0c0de098` → `0x0c1b5bd0` → `0x0035e360` and `0x0c0de12a` → `0x0c1b6380` → `0x0035dad0`. The divisions and remainder tests at `0x0035e364..0x0035e36e` and `0x0035dad6..0x0035dade` reject nondivisible lengths. On success the initializer stores the coefficient pointer and clears the state computed above. The observed four interpolation descriptors therefore have phase lengths 16, 16, 16 and 24 in physical row order. This does not assign that order to sample phases or to physical channels.

## One statically traced selector caller

The known ANC-assist setup calls `0x0c0f67ac` at `0x0c0f5d18`. Its first argument is the word at `0x200ca858`. The three comparisons in `0x0c0f67ac..0x0c0f67c8` recognize 32,000, 48,000 and 96,000 (the last is the literal at `0x0c0f6808`). The corresponding selectors passed at `0x0c0f67f8` are 1, 3 and 4, all decimation rows. For each of five bitmap-gated slots the caller can create one resampler with that selector; disabled slots receive a null pointer. Other rate words exit without selecting a bank in this caller. In particular, the initialized value 16,000 at `0x2407dc` is not one of the three matches. The table itself does not prove that the interpolation rows, factor-4 rows, or any of the recognized rate branches run on a particular device.

**Reproduce:** `python3 -B analysis/verify_xip_dsp_coefficient_banks.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_dsp_coefficient_banks.py) reads the pinned image and verifies the bounds and symmetry of the banks, selector order, scaling loops, initialization calls and three ANC-assist selector cases. This pass adds 1,248 documented data bytes and no walker roots; no firmware ran.
