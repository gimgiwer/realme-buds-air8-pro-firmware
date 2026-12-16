# DSTCN_DSCNN: channel reduction, two dense stages, and an optional sum

English | [Русский](xip-dstcn-dscnn-operator.ru.md) · [Built-in operator index](init-audio-state.md#operator-index) · [FC signed-halfword example](xip-fc-operator.md)

The compiled DSTCN_DSCNN routine runs one channel-wise numeric stage and two dense calls. It packs intermediate signed halfwords between them. If the input and output widths match, it adds one addressed input slice to the final float row before packing the output. The operator is in the 18-entry list, not the separate four-pointer CP registration. No model contents or on-device use are established here.

## Setup and addressed buffers

The descriptor at file `0x207340` stores ID `0x0203` and constructor pointer `0x0c109bdd` at file `0x207344`. The constructor's load at `0x0c109be0` takes run pointer `0x0c109c69` from file `0x0f1c54`, then stores it at object O+0x44. Let G be the geometry pointer at O+0x20, and let A, P, M be its unsigned halfwords at +0x00, +0x02 and +0x08. The constructor asks the established allocation helper for `12 × max(A,P,M)` bytes at alignment 16, and saves the scratch pointer S at O+0x28.

The worker at `0x0c109c68` uses the first and last 20-byte views for input and output. In each, it adds the two view offsets and scales the sum by the high byte of the associated buffer format before adding the buffer pointer. The stages below describe ordinary positive, aligned halfword rows and representable binary32 arithmetic. Example widths are logical element counts, not physical channels.

## Stages and scales

| Call in main XIP | Direct target and data flow |
| --- | --- |
| `0x0c109d74` | `0x002020d0`: channel-wise products from the addressed input, A float results into S. |
| `0x0c109d92` | `0x00201b44`: scale and saturating signed-halfword conversion of A floats from S into T = S + 4P bytes. |
| `0x0c109db8` | `0x00200ecc`: dense helper, B=1, A inputs at T to M float outputs at S. |
| `0x0c109dc8` | `0x00202914`: apply a per-element coefficient only for negative float values, then pack M halfwords from S into T. |
| `0x0c109de8` | `0x00200ecc`: dense helper, B=1, M inputs at T to P float outputs at S. |

The first helper's loop at `0x0020213e..0x0020217a` maintains four signed 64-bit accumulators, one per element in the group. Across tap iterations it advances the input by `2 × A × G[+0x06]` bytes and the coefficient pointer by eight bytes. The number of iterations comes from G+0x04. It converts the accumulators to binary32, then combines each with the common scale and its addend by fused multiply-add at `0x002021d2..0x002021fc`. This is a channel-wise reduction, distinct from the dense helper's packed dot product.

The first scale is `1 / 2^(30 − f_in − f_first)`; the two dense scales are `1 / 2^(q − f_out − f_stage)`, with q=22 when the stage tag is `0x0100` and q=30 otherwise. These are nominal formulas for the checked power-of-two shifts. Each dense call forwards the same stored type/layout words; the wrapper does not establish that every tag runs the same downstream arithmetic. The first saturating conversion and both negative-only packers use the output multiplier `2^(15 − f_out)`.

## Optional sum and final pack

The comparison at `0x0c109df0` takes the sum branch only when **A = P**. Otherwise the final pack reads the P float values directly from S. On equality, `0x0c109e52..0x0c109e6e` widens P input halfwords into T from element offset `(G[+0x04]−1) × G[+0x06] × A`, using scale `1 / 2^(15 − f_in)`. The vector add at `0x0c109e7a` writes S+T element by element into a third area at T+4P bytes. The final pack at `0x0c109e8a` uses that sum. The two paths apply the final slope **after** the choice of float row.

The packer at `0x00202914` differs from the earlier saturating converter: it scales negative inputs by their individual coefficient, scales all values by the output multiplier, applies the sign-dependent half-unit bias to the scaled value, truncates, and writes the **low 16 bits**. It has no saturating instruction. The example below covers finite, representable integer results.

```c
float scale = (float)(1 << (15 - output_exponent));
float y = x < 0.0f ? x * slope[k] : x;
float z = y * scale;
int32_t q = trunc_s32(z + (z > 0.0f ? 0.5f : -0.5f));
write_low_halfword(dst, k, q);
```

For invented float outputs `[-0.75, 0.5]`, slopes `[0.5, 0.25]`, and multiplier 2, the direct final pack gives `[-1, 1]`. If the widths match and the widened input slice is `[1.0, -2.0]`, the row becomes `[0.25, -1.5]` **before** the same pack and gives `[1, -1]`. Nothing in this example is a firmware coefficient or measured response.

## Code and data spans

The constructor code is `[0x0c109bdc, 0x0c109c54)`; its diagnostics at `0x0c109c3c` and `0x0c109c4c` go through the returning veneer `0x0c1b54b0`. The run code occupies `[0x0c109c68, 0x0c109e9a)` and returns zero on both observed data paths. The two new numeric entry spans are `[0x002020d0, 0x0020221e)` and `[0x00202914, 0x00202978)`. These calls provide no terminal edges.

<a id="data-spans"></a>

| Half-open unpacked range | Contents |
| --- | --- |
| `[0x0f1c54, 0x0f1c68)` | Run pointer, diagnostic pointers and constructor status word. |
| `[0x19dcfc, 0x19dd00)` | Odd pointer `0x00202915` for the negative-only packer. |
| `[0x19e17c, 0x19e180)` | Odd pointer `0x002020d1` for channel-wise arithmetic. |
| `[0x1a268c, 0x1a26b2)` | Input format diagnostic with NUL. |
| `[0x1a26b4, 0x1a26dc)` | Temporary-buffer diagnostic with NUL. |
| `[0x1f348, 0x1f34c)` | Numeric worker's binary32 zero literal. |
| `[0x20732c, 0x207340)` | NUL-terminated `op_dstcn_dscnn_init` diagnostic name. |

Seven ranges add **130 typed bytes**. The descriptor, display name and shared veneer targets previously mapped are not counted again. Verify with `python3 -B analysis/verify_xip_dstcn_dscnn_operator.py unpacked.bin` (Capstone 5). It only reads the pinned image and checks a synthetic model of the arithmetic.
