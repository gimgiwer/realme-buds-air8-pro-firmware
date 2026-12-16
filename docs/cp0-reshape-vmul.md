# CP slot 0: RESHAPE and VMUL

English | [Русский](cp0-reshape-vmul.ru.md) · [Stock CP operator registration](cp0-code.md#four-enn-operator-constructors-and-their-run-callbacks) · [Shared conversion helpers](xip-add-operator.md)

The stock CP initialization path registers both operators. The `RESHAPE` worker moves a contiguous sequence and can change its representation; `VMUL` multiplies corresponding elements and can broadcast a later input. The registry and callbacks do not establish which operator a model selected or ran. This trace does not read model data.

## RESHAPE: movement and format conversion

The existing descriptor at file `0x207408` points to constructor `0x0020912c`. It loads odd run pointer `0x00209139` from file `0x02625c`, stores it at instance offset +`0x44` and returns zero. The active instruction ranges are `[0x0020912c, 0x00209134)` and `[0x00209138, 0x0020923a)`; neither contains its following literal words.

The worker uses the first 20-byte binding as input and the last as output. Each binding's first word leads to its buffer record; the next two words are offsets added together before the byte stride is applied. The element count at `0x00209142..0x00209150` is the product of shape halfwords at +`0x02` and +`0x04`. The two ordinary tags are signed halfword `0x0200` and binary32 `0x0403`.

| Input → output | Ordinary path |
| --- | --- |
| Halfword → halfword | Copy two bytes per element at `0x002091c0`. No recalculation using fractional fields. |
| Binary32 → binary32 | Copy four bytes per element at `0x002091ec`. No transpose or stride between elements. |
| Halfword → binary32 | At `0x002091ae`, call `0x00201c60` with scale `1/(1 << (15 - input_frac))`. The input fractional field is signed at buffer record +`0x10`. |
| Binary32 → halfword | Call the same signed packer `0x00201b44` twice, at `0x00209210` and `0x00209224`, with the same input pointer, output pointer and element count both times. |

On the last route, the first scale is `1 << (15 - input_frac)`, using the **input** record's fraction field; the second scale is the unsigned shape halfword at +`0x02` converted numerically to binary32. On ordinary separate buffers, the second pack writes over the first and determines the final output. It does not read back the first packed words. For a synthetic three-element input [0.25, −0.5, 1.5], shape [unused, 3, 1], and input fraction 13, the first pass with scale 4 writes [1, −2, 6], then the second with scale 3 writes [1, −2, 5]. Both packs apply the established sign-dependent half-unit bias, truncation and signed-16 saturation.

## VMUL: linkwise product and scalar broadcast

The existing descriptor at file `0x207438` points to constructor `0x00209684`. It installs odd run pointer `0x00209461` from file `0x026808` at instance +`0x44`. It requests two scratch buffers of 4N bytes with alignment 16 and stores them at +`0x24` and +`0x28`. N is the first halfword of the instance's shape record, not the shape product used by `RESHAPE`. A value 1 in the first binding's halfword at +`0x0c` takes a logging branch in the constructor, but both paths return zero. The active instruction ranges are `[0x00209460, 0x00209674)` and `[0x00209684, 0x002096de)`; all diagnostic calls in the run and constructor have explicit continuation.

The worker initializes the accumulator from the first input as a full N-element vector. At `0x002095f8..0x00209608` it copies binary32 input; the halfword path at `0x00209632..0x0020965e` widens and scales by the input record's reciprocal Q factor. The last binding names the output. For each intervening input, the comparison at `0x002094f2..0x002094fc` tests the binding's +`0x0c` halfword, not the type tag with the same offset in the buffer record. Exactly 1 selects one addressed scalar; otherwise the ordinary route reads a full vector.

- **Vector:** Copy binary32 data or widen and scale halfwords into the other scratch buffer. The CP0 multiply at `0x0020269c`, called from `0x002094d4`, multiplies a float pair per element and stores back into the accumulator.
- **Scalar:** Load one addressed binary32 value or widen and scale one signed halfword. The loop at `0x00209572..0x00209586` multiplies every accumulator element by it and writes in place. The first input does not use this scalar loop.

For ordinary supported tags, each multiplication writes a binary32 result before processing the next binding. At the end, `0x0020966a` copies binary32 output or `0x00209628` quantizes to halfwords using the output record's fractional field. There is no sum across elements in this worker.

```c
for (unsigned k = 0; k < N; ++k)
    acc[k] = decode_f32(input[0], k);
for (unsigned j = 1; j < input_count; ++j) {
    bool scalar = input[j].binding_halfword_at_0c == 1;
    for (unsigned k = 0; k < N; ++k)
        acc[k] = f32(acc[k] * decode_f32(input[j], scalar ? 0 : k));
}
write_output(output, acc, N);
```

As a synthetic example, halfwords [3, −4] scaled by 1/2, a later halfword scalar −3 scaled by 1/2, and a binary32 vector [2, 0.5] give [−4.5, 1.5] before output packing. Unit output scale gives halfwords [−5, 2]. For three binary32 inputs with words `0x3f800001`, `0x3f800001`, `0x3fc00001`, list-order products round to `0x3fc00004`. Grouping the last two products first gives `0x3fc00005`. These examples are not model values.

## Byte evidence

| Half-open unpacked range | Contents |
| --- | --- |
| `[0x02625c, 0x026260)` | RESHAPE run pointer. |
| `[0x026364, 0x026370)` | RESHAPE diagnostic pointers and return word. |
| `[0x02679c, 0x0267ac)` | VMUL run diagnostic pointers and a binary32 zero literal. |

These ranges add 32 documented data bytes. The VMUL constructor pointer pool and both descriptor records are already covered; they are checked but not counted again. Run `python3 -B analysis/verify_cp0_reshape_vmul.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_cp0_reshape_vmul.py) pins the stock image and checks the instructions and finite arithmetic examples without running firmware or inspecting models.
