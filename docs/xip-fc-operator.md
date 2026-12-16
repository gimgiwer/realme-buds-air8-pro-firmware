# Main XIP: the FC voice operator

English | [Русский](xip-fc-operator.ru.md) · [Register-all and stock CP lists](init-audio-state.md#the-18-entry-list-and-the-four-entry-list) · [Signed-halfword output conversion](xip-add-operator.md#arithmetic-and-rounding)

The compiled `FC` operator in **1.1.0.90** has a packed signed-halfword dot-product path. In the case traced here, it saturates each two-product addition into the integer accumulator, converts the resulting dot product to binary32, then applies its scale and floating bias in one fused operation. No model payload or shipped coefficient values are needed for this trace.

## Constructor, call and shape

Register-all entry 7 at file `0x242dcc` points to the existing descriptor at file `0x207358`: numeric ID `0x0006` and odd constructor `0x0c109e9d` (word at file `0x20735c`). The constructor at `0x0c109e9c` installs the odd run pointer `0x0c109f0d` from file `0x0f1efc` at instance +`0x44`. It requests scratch space for `4 × P × B` bytes, aligned to 16, where P and B are halfwords at +2 and +4 of the shape record reached through instance +`0x20`. Scratch is stored at +`0x28`. The constructor’s unsigned range check accepts layout words `0x0100..0x0200`; it does not prove that the backend implements every value in that range.

The run entry `0x0c109f0c` calls through XIP veneer `0x0c1b5890` to CP slot-0 helper `0x00200ecc`. The shape record supplies the number of input elements D at +0, output elements P at +2 and batch rows B at +4. The worker passes those three values and the coefficient record’s layout and type tags on the stack. The input and output starting addresses use the first and last 20-byte list entries’ summed element offsets, multiplied by the high byte of their respective type fields. The coefficient base and binary32 bias pointer are read from the separate record reached through instance +`0x1c`.

This page follows the backend case with coefficient type `0x0200`, layout `0x010d`, B=1, and positive D and P both divisible by four. The four-descriptor stock CP registration does not include `FC`. Its presence in the register-all list does not prove an active device configuration.

## Packed four-output reduction

At `0x00200edc..0x00200efa` the CP helper checks the coefficient type and layout. The B=1 comparison at `0x00200f08` goes to `0x0020137c`. There the traced inner loop consumes four signed input halfwords in eight bytes and 32 coefficient bytes for a group of four outputs. The coefficient tile holds four consecutive signed-halfword coefficients for each of the four output lanes. `SMUAD` sums two signed products at a time; each pair sum is separately added to its lane’s accumulator by signed saturating `QADD`. The loop advances the input by eight bytes and the coefficient tile by 32 bytes. It starts the next output group with fresh accumulators and the same input row.

For fractional fields `f_in` and `f_coef`, the XIP worker forms the reciprocal of the positive representable integer `1 << (30 - f_in - f_coef)` with a binary32 division. At `0x00201444..0x002014b4` the backend converts the integer sums to binary32 and fuses each scaled sum into the corresponding binary32 bias value.

```c
// B == 1, D and P positive multiples of 4; each pair sum fits s32.
for (unsigned g = 0; g < P/4; ++g) {
    int32_t acc[4] = {0, 0, 0, 0};
    for (unsigned tile = 0; tile < D/4; ++tile) {
        for (unsigned lane = 0; lane < 4; ++lane) {
            unsigned k = 4*tile;
            unsigned w = ((g * (D/4) + tile)*4 + lane)*4;
            int32_t p01 = x[k]   * coef[w]   + x[k+1] * coef[w+1];
            int32_t p23 = x[k+2] * coef[w+2] + x[k+3] * coef[w+3];
            acc[lane] = sat32_add(sat32_add(acc[lane], p01), p23);
        }
    }
    for (unsigned lane = 0; lane < 4; ++lane)
        scratch[4*g+lane] = fmaf((float)acc[lane], scale, bias[4*g+lane]);
}
```

For synthetic input `[1, 2, −3, 4]`, four coefficient rows `[1,1,1,1]`, `[0,0,1,0]`, `[2,−1,0,1]`, `[0,1,1,0]` give integer dots `[4,−3,4,−1]`. With both fractional fields 14 and bias `[0.5,−0.25,0,0.25]`, the scratch result is `[1.5,−1,1,0]`. Saturation is not deferred to the end of the dot product: the representable pair sums `[1800000000,1800000000,−1800000000,0]` give 347,483,647 after sequential signed saturation, not 1,800,000,000.

## Output without activation

When instance halfword +`0x0e` is zero, tag `0x0403` copies P binary32 words from scratch using the call at `0x0c109fc4`. Tag `0x0200` takes the branch at `0x0c10a052` and calls the shared halfword quantizer at `0x0c10a08c`, with output scale `1 << (15 - f_out)` for the supported arithmetic range. At output scale 1, the synthetic scratch values above become `[2,−1,1,0]`. The nonzero-activation branch hands scratch and output regions to a separate callback and is not expanded here.

## Byte evidence

| Half-open unpacked range | Bytes | Contents |
| --- | ---: | --- |
| `[0x0f1efc, 0x0f1f0c)` | 16 | Run pointer and constructor diagnostic words |
| `[0x0f20b8, 0x0f20c0)` | 8 | Worker output-format diagnostic pointer and return word |
| `[0x19d89c, 0x19d8a0)` | 4 | Odd packed CP helper pointer in the XIP veneer |
| `[0x1a26e8, 0x1a2701)` | 25 | Output-format diagnostic plus NUL |
| `[0x20734c, 0x207357)` | 11 | Constructor’s local diagnostic label plus NUL |

Run `python3 -B analysis/verify_xip_fc_operator.py unpacked.bin` with Capstone 5. The checker verifies the pinned image, entry bindings, packed arithmetic and synthetic results without executing firmware or inspecting model weights.
