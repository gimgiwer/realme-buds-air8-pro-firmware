# Main XIP: the MEAN_SQUARE voice operator

English | [Русский](xip-mean-square-operator.ru.md) · [Operator registry](cp0-code.md#four-enn-operator-constructors-and-their-run-callbacks) · [Register-all list](init-audio-state.md#the-18-entry-list-and-the-four-entry-list)

The compiled `MEAN_SQUARE` operator in **1.1.0.90** reduces each column of a two-dimensional input to one binary32 mean of squares. It uses a fused square-and-accumulate on both checked input formats. It does not take a square root or reduce the entire input to one value.

## Descriptor and constructor

The 18-pointer register-all list contains the pointer at file `0x242ddc` to the descriptor at file `0x2073ec`: numeric ID `0x0202`, Thumb constructor `0x0c10ab89` and name pointer `0x2c1ba8ac`. The common registry copy at `0x0c108ddc..0x0c108de8` carries these three words together. The constructor at `0x0c10ab88` installs the odd callback pointer `0x0c10aa59` at instance +`0x44`. It accepts a dimension count of 2 at the record pointed to by instance +`0x20`, input tag `0x0200` or `0x0403`, and output tag `0x0403`; the other checked constructor branches return `0x80000008`.

This operator is absent from the separately traced four-descriptor stock CP registration. The register-all descriptor and constructor establish compiled behavior, not that any device invoked this operator. No model payload is needed to trace it.

## Per-column reduction

The worker at `0x0c10aa58` uses the first 20-byte entry of the instance list at +`0x18` as input and the last entry (halfword count at +`0x12` minus one) as output. The first pointer in each entry leads to its buffer record. The input buffer record at +`0x1c` points to two halfwords: columns, then rows. These are extents, separate from the constructor’s dimension count of 2. At `0x0c10aa74..0x0c10aa7c` the output base is adjusted by the sum of the last entry’s two offsets, scaled by the high byte of its type word. The accepted output tag gives four-byte slots. The input routes use the first entry’s corresponding offset sum, scaled by two or four bytes.

- **Binary32, `0x0403`:** At `0x0c10aac2..0x0c10aade` the inner stride is four bytes times the column count. The sum starts at +0, uses `VFMA` with the same sample as both multiplicands, then divides by the positive row count. The next column starts one float later.
- **Signed halfword, `0x0200`:** At `0x0c10aaf8..0x0c10ab20` the code reads a signed halfword at input buffer record +`0x10`. For the checked arithmetic with a representable positive power of two, it forms the reciprocal of `1 << (15 - frac_field)`. At `0x0c10ab2c..0x0c10ab50` it sign-extends each sample, converts to binary32, multiplies by this reciprocal and only then squares in the fused sum. Each column advances two bytes; the inner stride is two bytes times the column count. The divided result is still stored as binary32.

C-like sketch for positive in-range extents and finite ordinary samples. The input and output base adjustments described above have already been applied.

```c
for (unsigned c = 0; c < columns; ++c) {
    float acc = 0.0f;
    for (unsigned r = 0; r < rows; ++r) {
        size_t k = r * columns + c;
        float sample = input_is_halfword
            ? f32((float)input_i16[k] * reciprocal_scale)
            : input_f32[k];
        acc = fmaf(sample, sample, acc);
    }
    output_f32[c] = f32(acc / (float)rows);
}
```

With binary32 rows `[1, -2]`, `[3, 4]`, `[-5, 6]` the output words are `0x413aaaab` and `0x41955555` (35/3 and 56/3 to binary32). With halfword rows `[-8, 4]`, `[0, -12]` and fractional field 13, the scale is 1/4 and the outputs are 2 and 5. Rounding the square before adding can differ: one column with samples `0x3c343958` and `0x3d8f5c29` gives `0x3b248733` with fusion and `0x3b248734` without it.

## Byte evidence

| Half-open unpacked range | Bytes | Contents |
| --- | ---: | --- |
| `[0x0f2b84, 0x0f2b88)` | 4 | Binary32 zero that seeds both sums |
| `[0x0f2be4, 0x0f2bf8)` | 20 | Run pointer, return word and constructor diagnostic pointers |
| `[0x1a2708, 0x1a2720)` | 24 | Input format diagnostic plus NUL |
| `[0x1a2880, 0x1a28a9)` | 41 | Dimension and output format diagnostics with both NULs |
| `[0x1a28ac, 0x1a28b8)` | 12 | Operator name plus NUL |
| `[0x2073ec, 0x2073f8)` | 12 | Registry descriptor |

The walker starts the constructor and the run callback at their checked Thumb pointers. The two instruction ranges add 390 candidate bytes: 92 in the constructor and 298 in the reduction. These counts exclude both literal pools.

Run `python3 -B analysis/verify_xip_mean_square_operator.py unpacked.bin` with Capstone 5. The checker verifies the pinned image and the constructor, loops, literal references and synthetic arithmetic cases. It does not read model weights or execute firmware.
