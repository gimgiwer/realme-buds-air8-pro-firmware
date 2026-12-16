# Main XIP CONCAT: contiguous and interleaved rows

English | [Русский](xip-concat-operator.ru.md) · [Compiled registration lists](init-audio-state.md) · [Mean-square operator](xip-mean-square-operator.md)

The compiled CONCAT descriptor at file `0x2072c4` stores ID `0x000a`, Thumb constructor `0x0c109909` and name pointer `0x2c1ba4f8`. The 18-entry register-all list points to it at file `0x242de8`. The independently traced four-entry CP list at `0x24252c` contains CONV1, RESHAPE, GRU and VMUL, not CONCAT. The code below proves two compiled local layouts, not that any device configuration registered or executed them.

## Constructor and binding layout

Constructor `0x0c109908` reads a mode halfword from the pointer at operator +`0x20`. For zero it stores Thumb `0x0c109769` at +`0x44`; the nonzero branch calls the layout check at `0x0c109854` and on success stores `0x0c109699` in the same slot. The former interleaves input columns, the latter concatenates contiguous slices within each output row. The check's diagnostic calls return to the status path. Both constructor branches end at explicit returns; diagnostic calls here are not terminal walker edges.

The run callbacks read the binding count from +`0x12` and the table pointer from +`0x18`. Each 20-byte binding starts with a tensor pointer and has two offset words at +`0x04` and +`0x08`. The last binding supplies the destination. Both callbacks form a byte address by adding the two binding offsets, multiplying by the high byte of the tensor format at tensor +`0x0c`, then adding the tensor buffer pointer from +`0x04`. They load the input width from the first halfword of a shape record and the row count from the second halfword of the destination shape record, using the pointer at tensor +`0x1c`. Rows and widths here refer to internal halfword arrays, not physical channels.

## C-like reconstruction

The model covers matching layouts, ordinary signed-halfword data, positive row/count inputs and representable shifts. The signed scale halfwords at tensor +`0x10` set the shift difference. A positive output-minus-input difference uses arithmetic right shift. Otherwise the callback shifts the sign-extended word left by the opposite difference (including zero). Each store writes the low halfword. This is not a float conversion or a saturating PCM gain operation.

```c
// M input bindings and one output binding, each 20 bytes.
// base(t) = t.buffer + (t.format >> 8) * (t.offset0 + t.offset1), in bytes.
// The interleaved example assumes equal input widths W.
size_t out_cursor = 0;
for (unsigned r = 0; r < output.height; ++r) {
    for (unsigned i = 0; i < M; ++i) {
        for (unsigned k = 0; k < input[i].width; ++k) {
            unsigned in_index = r * input[i].width + k;
            int16_t x = load_halfword(base(input[i]), in_index);
            int delta = output.scale - input[i].scale;
            int32_t y = delta > 0 ? arithmetic_right_shift(x, delta)
                                  : left_shift_word(x, -delta);
            unsigned j = mode ? out_cursor++ : (r * W + k) * M + i;
            store_low_halfword(base(output), j, y);
        }
    }
}
```

For a two-input, two-row example, A has rows [8, −6] and [14, 2], B has [1, −2] and [3, 4], with differences +1 for A and −1 for B. Nonzero mode produces **[4, −3, 2, −4, 7, 1, 6, 8]**. Zero mode produces **[4, 2, −3, −4, 7, 6, 1, 8]**. This follows the machine order: the first route advances the destination by two bytes per sample; the second advances it by twice the number of inputs and starts the next input at the next column of that row.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x0c109908..0x0c10992a` | Mode load, saved run pointer and explicit return. |
| `0x0c109854..0x0c1098ea` | Contiguous-layout check and explicit status return after its diagnostic calls. |
| `0x0c109698..0x0c1096c4`, `0x0c1096e4..0x0c109710` | Binding stride, output and input bases, row byte offset and scale difference. |
| `0x0c109720..0x0c109740`, `0x0c109748..0x0c109764` | Consecutive halfword stores with right/left shifts and the outer row loop. |
| `0x0c10976c..0x0c1097ac`, `0x0c1097ba..0x0c109804` | Interleaved output base, row/column index and 2M-byte destination stride. |
| `0x0c10980a..0x0c109832`, `0x0c109842..0x0c109852` | Interleaved right/left shift and halfword stores, with row and binding advances. |

## Checked file spans

| Half-open unpacked range | Content |
| --- | --- |
| `0x2072c4..0x2072d0` | CONCAT operator descriptor; constructor pointer at `0x2072c8`. |
| `0x0f192c..0x0f1938` | Run pointers at `0x0f192c` and `0x0f1930`, then the status word `0x80000010`. |
| `0x1a24f8..0x1a24ff` | Name including its NUL terminator. |

These three spans add 31 documented bytes. The two registration lists are existing evidence and are not counted again. Run `python3 -B analysis/verify_xip_concat_operator.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_concat_operator.py) checks the pinned digest, pointer locations, register operations and the two synthetic layouts without executing firmware.
