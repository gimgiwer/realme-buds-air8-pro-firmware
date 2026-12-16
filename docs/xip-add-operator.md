# Main XIP: the ADD voice operator

English | [Русский](xip-add-operator.ru.md) · [Register-all list and stock CP initialization](init-audio-state.md#the-18-entry-list-and-the-four-entry-list) · [MEAN_SQUARE operator](xip-mean-square-operator.md)

The compiled `ADD` operator in **1.1.0.90** adds equal-length vectors of signed halfwords. It rescales each input separately into binary32, adds the vectors in list order, then scales and saturates the result back to signed halfwords. There is no division by the number of inputs.

## Registration, layout and scratch

Register-all entry 8 at file `0x242dd0` points to the 12-byte descriptor at file `0x207260`. That record contains numeric ID `0x000f`, Thumb constructor `0x0c108fbd` and name pointer `0x2c1ba310`. The constructor loads odd run pointer `0x0c108ebd` from file `0x0f1004` and writes it to instance +`0x44`. At `0x0c108fde..0x0c108ffe` it requests two scratch buffers of four bytes per element with alignment 16 and stores their returned addresses at +`0x24` and +`0x28`. Element count is the halfword reached through instance +`0x20`. The separately traced four-descriptor stock CP registration does not include this record. The table shows compiled code; it does not establish a live call.

The run callback at `0x0c108ebc` reads the instance’s list pointer at +`0x18` and count at +`0x12`. It uses 20-byte entries, with the last entry as output and the preceding entries as inputs. The first pointer in an entry leads to its buffer record. Each effective data pointer is `record.base + (entry.offset1 + entry.offset2) * (record.format >> 8)`, using the base at record +`0x04`, the type halfword at +`0x0c` and the two offset words in the entry at +`0x04` and +`0x08`. This calculation picks a starting address; the leaf conversions actually read or write signed halfword-sized elements. The format width in that address calculation is not a dtype check.

## Arithmetic and rounding

The first input is converted directly into the first scratch buffer at `0x0c108f20`. For each remaining input, `0x0c108f6a` converts into the second scratch buffer and `0x0c108f76` adds it into the first. The ordinary CP0 leaf entries reached through the three XIP veneers are:

| Operation | Veneer | CP slot-0 entry | Instruction evidence |
| --- | --- | --- | --- |
| Widen signed halfwords and multiply by the supplied float scale | `0x0c1b5a40` | `0x00201c60` | `LDRSH`, `VCVT.F32.S32`, `VMUL.F32` and float stores, including the tail. |
| Add one binary32 pair per element | `0x0c1b5610` | `0x00202600` | `VADD.F32` followed by a float store. |
| Scale and convert back to signed halfwords | `0x0c1b6550` | `0x00201b44` | `VMUL.F32`, sign-dependent bias, `VCVT.S32.F32`, `SSAT #16` and halfword stores. |

Each record has a signed field at +`0x10`. For ordinary fields where `1 << (15-frac)` is a representable positive signed integer, the input scale is its reciprocal, while the output scale is that power of two itself. The callback passes the output scale to the conversion at `0x0c108fac`. The scalar tail exposes the output sequence at `0x00201c30..0x00201c54`: multiply, add 0.5 when the result is positive or subtract 0.5 otherwise, truncate toward zero, then clamp to −32,768…32,767. The bias is a binary32 operation, so the sequence should not be replaced by an exact-real rounding formula.

C-like sketch for a nonempty input list, valid ranges, finite values and representable signed conversion intermediates. Each vector has the same element count `N`.

```c
for (unsigned n = 0; n < N; ++n) {
    float a = f32((float)input[0][n] * input_scale[0]);
    for (unsigned j = 1; j < input_count; ++j) {
        float b = f32((float)input[j][n] * input_scale[j]);
        a = f32(a + b);
    }
    float y = f32(a * output_scale);
    float biased = f32(y > 0.0f ? y + 0.5f : y - 0.5f);
    output[n] = sat16(trunc_i32(biased));
}
```

With inputs `[1, -1, 32767, -32768]` and `[0, 0, 32767, -32768]`, input scales 1/2 and 1, and output scale 1, the result is `[1, -1, 32767, -32768]`. A single-element example shows the addition order: values 32,767, 2⁻²⁰ and −32,767 in that order produce zero in binary32. If the opposite signed values were added first, the small term would survive and yield 1 at output scale 2²⁰. These are synthetic inputs, not recovered audio or model settings.

## Byte evidence

| Half-open unpacked range | Bytes | Contents |
| --- | ---: | --- |
| `[0x0f1004, 0x0f1008)` | 4 | Odd run pointer |
| `[0x19d61c, 0x19d620)` | 4 | Binary32 vector-add veneer target |
| `[0x19da4c, 0x19da50)` | 4 | Signed-halfword widening veneer target |
| `[0x19e55c, 0x19e560)` | 4 | Signed-halfword quantization veneer target |
| `[0x1a2310, 0x1a2314)` | 4 | Operator name and NUL |
| `[0x207260, 0x20726c)` | 12 | Operator descriptor |

Run `python3 -B analysis/verify_xip_add_operator.py unpacked.bin` with Capstone 5. The checker verifies the pinned image, entry and veneer pointers, relevant instruction operands and synthetic arithmetic cases. It does not interpret model payloads or run firmware.
