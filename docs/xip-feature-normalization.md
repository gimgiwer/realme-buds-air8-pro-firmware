# Main XIP: FEATNORM feature normalization

English | [Русский](xip-feature-normalization.ru.md) · [Register-all list](init-audio-state.md#the-18-entry-list-and-the-four-entry-list) · [Mean of squares](xip-mean-square-operator.md)

The compiled `FEATNORM` operator in **1.1.0.90** normalizes each row by the square root of its mean square plus an epsilon. It does not subtract the row mean. Its signed-halfword branch sums squares before converting to float and quantizes epsilon in that input domain; the binary32 branch uses a fused floating-point sum.

## Descriptor and row layout

The 18-pointer register-all list entry at file `0x242df0` points to the descriptor at `0x207364`: ID `0x0200`, odd constructor word `0x0c10a47d` and name pointer `0x2c1ba750`. The constructor at `0x0c10a47c` installs the odd run pointer `0x0c10a0c1` from file `0x0f24f0` into instance +0x44. Input tags `0x0200` and `0x0403` are accepted; the output tag must be `0x0200`. Mismatches take the `0x80000008` return. A successful construction reserves four bytes per feature with alignment argument 16 and stores the scratch pointer at instance +0x24.

The worker at `0x0c10a0c0` takes the first 20-byte entry of the instance list at +0x18 as input and the last as output. The input buffer record's +0x1c points to the width C and row count as consecutive halfwords. Both checked loops consume each row as C contiguous values. The output base uses the last entry's two offsets, added and scaled by the high byte of its type word. The input base adjusts the first entry's offset sum by the element width of the selected branch. None of these layout facts identifies a physical channel.

The descriptor is absent from the separate four-pointer CP registration. This establishes compiled code and its descriptor, not that any stock session dispatched it.

## Arithmetic and output handoff

For positive extents, finite ordinary values and representable conversion operands, the row loops perform the following arithmetic. The epsilon is read as binary32 from +4 of the configuration record pointed to by instance +0x20. The square-root veneer at `0x0c1b6630` reaches `0x002081d8`, whose nonnegative path uses `VSQRT`.

```c
// Floating-point input, one row of C features.
float sum_f = 0.0f;
for (unsigned c = 0; c < C; ++c)
    sum_f = fmaf(input_f32[c], input_f32[c], sum_f);
float inv_f = 1.0f / sqrtf(sum_f / (float)C + epsilon);

// Signed halfword input, one row of C raw words.
int64_t sum_i = 0;
for (unsigned c = 0; c < C; ++c)
    sum_i += (int32_t)input_i16[c] * input_i16[c];
float power = (float)(1 << (2 * (15 - input_frac)));
int32_t eps_i = trunc_s32(power * epsilon);
float inv_i = 1.0f / sqrtf((float)sum_i / (float)C + (float)eps_i);

// Element staging on either branch, with its own multiplier conversion.
float normalized = input_value * reciprocal_root;
scratch[c] = has_addend ? fmaf(normalized, multiplier, addend)
                       : normalized * multiplier;
```

The floating-point path accumulates square products with `VFMA.F32` and divides only after summing the row. The halfword path uses `SMLALBB` with signed 16-bit samples to accumulate into two words. At `0x0c10a22e`, the conversion veneer at `0x0c1b5dc0` reaches `0x002bc2d0`, which returns binary32 bits for the signed 64-bit total. The epsilon conversion uses truncation toward zero before that integer is widened back to binary32. It is not a float multiplication used directly inside the square root.

The multiplier array advances with the flat input index in both branches. The optional addend, if present, instead starts at its base again for each row, so it is indexed by column. In the halfword branch, the signed halfword multiplier is divided by `1 << (15 - multiplier_frac)`; the optional signed 32-bit addend is divided by `1 << addend_shift`. In the binary32 branch both operands are floats and need no such conversion. Both paths multiply the input by the reciprocal root **before** multiplying by the multiplier or performing the fused add.

The scratch vector stores floats even though the constructor accepts a halfword output tag. The last call for a row is indirect through instance +0x40: `0x0c10a2e2` for halfword input or `0x0c10a424` for binary32 input. It receives the scratch reference and a row destination record with the output address, length, tag and fractional field. The selected writer or its final rounding and clipping are not established by this pass.

## Numerical examples

With float rows (3,4) and (0,−5), epsilon 3.5 gives a denominator of 4 for each row. With multipliers (2,1) and (8,2) and the shared addend (1,−1), the scratch results are (2.5,0) and (1,−3.5).

For raw halfwords (1,5), input fractional field 14 and epsilon 0.9375, epsilon times four is 3.75 but the integer used is **3**. The resulting denominator is exactly 4. With halfword multipliers (3,2) and multiplier fractional field 14, plus signed addends (−3,4) with shift 2, the scratch outputs are (−0.375,2.25), words `0xbec00000` and `0x40100000`. These are synthetic inputs, not extracted model coefficients or measured output.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x0c10a47c..0x0c10a4ee`, `0x0c10a480..0x0c10a488` | Constructor checks, scratch allocation and installed run pointer. |
| `0x0c10a0c0..0x0c10a10c`, `0x0c10a19e..0x0c10a1b8`, `0x0c10a340..0x0c10a34e` | Entry layout, width and row extents, output pointer, and the two input offsets. |
| `0x0c10a18e..0x0c10a1f8`, `0x0c10a21e..0x0c10a252` | Epsilon conversion into the signed input domain, integer sum and reciprocal root. |
| `0x0c10a398..0x0c10a3c6` | Fused square accumulation, divide by width, float epsilon and reciprocal root. |
| `0x0c10a278..0x0c10a2b0`, `0x0c10a30e..0x0c10a338`, `0x0c10a3d6..0x0c10a3f0`, `0x0c10a45e..0x0c10a476` | Lane multipliers and optional addends, followed by float scratch stores. |
| `0x0c10a2ca..0x0c10a2e2`, `0x0c10a40a..0x0c10a424` | The two row-output callbacks and their destination records. |

## Local literals

| Half-open unpacked range | Content |
| --- | --- |
| `[0x0f2478, 0x0f247c)` | Zero used for accumulation. |
| `[0x0f24f0, 0x0f2500)` | Constructor run pointer, diagnostics and error value. |
| `[0x19ddcc, 0x19ddd0)`, `[0x19e63c, 0x19e640)` | Integer conversion and square-root veneer target words. |
| `[0x1a2720, 0x1a274f)` | Output format diagnostic with terminating NUL. |
| `[0x1a2750, 0x1a2759)`, `[0x207364, 0x207370)` | Operator name and descriptor. |

These ranges add 96 typed bytes. The shared input-format diagnostic is already mapped. Run `python3 -B analysis/verify_xip_feature_normalization.py unpacked.bin` (Capstone 5) against the checked image. The verifier does not read model weights or execute firmware.
