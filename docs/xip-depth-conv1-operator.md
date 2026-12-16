# DEPTH_CONV1: compiled setup and float output

English | [Русский](xip-depth-conv1-operator.ru.md) · [Operator index](init-audio-state.md#operator-index) · [Signed accumulation and conversion](xip-feature-normalization.md)

The compiled DEPTH_CONV1 operator has a directly traceable signed-halfword numeric path. The path accumulates wide signed products, converts the totals to float, and performs a fused scale-and-add before writing binary32 results. The compiled entry appears in the 18-entry list but not in the separately observed four-pointer CP registration. This does not establish that the earbuds use this operator.

## Constructor and temporary storage

The descriptor at file `0x207320` has ID `0x0201` and the stored Thumb constructor `0x0c1099f5` at file `0x207324`. The constructor's load at `0x0c1099f8` reads `0x0c109aa1` from file `0x0f1a88`; `0x0c109a06` installs the pointer in object O+0x44.

Let G be the geometry pointer at O+0x20. The constructor multiplies the unsigned halfwords at G+0x02 and G+0x04, asks the ordinary aligned allocation helper `0x0c106ba0` for four bytes per element with alignment 16, and stores the result at O+0x28. The helper zeros those bytes on success. The constructor clears O+0x24.

Its checks compare the first input descriptor's format with `0x0200` and the associated layout halfword at `(O+0x1c)->+0x14` with the inclusive interval `0x0100..0x0200`. It reads selector O+0x0e and count O+0x14 as halfwords: selector 7 requires count 3; other selectors take the count-2 comparison. The successful constructor returns 0. Its checked mismatch paths call a returning diagnostic veneer and return `0x80000008`.

## Numeric handoff

The run callback at `0x0c109aa0` reads two signed halfwords at descriptor offset +0x10, one from the first input and one from the associated kernel descriptor. The first-view address is based on the input descriptor's buffer pointer plus the sum of the two view offsets times the format's high byte. With an ordinary exponent n = 30 − input exponent − kernel exponent in 0–31, the callback computes binary32 `1.0f / float(1u << n)`. This is a fixed-point scale conversion, not gain in decibels.

At `0x0c109b2c`, the callback calls `0x0c1b53a0`; veneer word `0x00201d05` at file `0x19d3ac` resolves to the numeric entry `0x00201d04`. For selector 0, the wrapper sends the address from the last view as the destination. A nonzero selector sends the temporary pointer O+0x28 instead. The call also passes the stack arguments G+0x08, G[+0x00] × G[+0x0a], G+0x0c, G+0x02, G+0x04 and the layout halfword (G offsets designate halfword values). This is the machine's argument packing, not a reconstruction of every geometry field.

The numeric callee enters the observed compute arm only for layout `0x010d`, a narrower condition than the constructor's range. It uses signed 16-bit products in 64-bit accumulators, including `SMLALBB` at `0x00201eca`. Four conversions at `0x00201fcc..0x00201ff0` call the signed-64-to-binary32 helper `0x002bc2d0`. The tail at `0x00201ffc..0x00202036` loads four float addends, applies the common scale with `VFMA.F32` and stores four floats. There is no signed-16 saturation in that numeric output store.

```c
// Ordinary shift exponents and the traced signed-halfword numeric branch.
unsigned n = 30 - input_exponent - kernel_exponent;
float gain = 1.0f / (float)(1u << n);
int64_t acc = sum_signed_halfword_products();
float value = fmaf((float)acc, gain, addend);
```

For example, signed products 12, −12 and 12 give accumulator 12. With input and kernel exponents both 10, the scale is 1/1,024; with addend 0.125, the fused result is 0.13671875. This illustrates one accumulator's arithmetic without assuming a particular kernel shape or any device coefficients.

## Optional result step and code boundaries

After the direct call, selector 0 returns without an additional indirect call. Nonzero selectors assemble a temporary and destination pair and call the live pointer at O+0x40. Selector 7 supplies extra fields at `0x0c109b96..0x0c109bac`; selector 9 supplies two destination-shape halfwords at `0x0c109bbe..0x0c109bc8`. Other nonzero selectors pass null as the optional third argument. The wrapper returns 0 on all three observed continuations; it does not forward the indirect return. These slices do not establish the live callback's identity or what output it produces.

The constructor body is `[0x0c1099f4, 0x0c109a88)` and the XIP run body is `[0x0c109aa0, 0x0c109bda)`. The numeric entry's two code spans are `[0x00201d04, 0x0020209a)` and `[0x002020a0, 0x002020c6)`, excluding alignment and the interior zero literal. The other-layout branch restores registers and tail-calls the returning logger at `0x002b2a70`. No terminal edge is asserted.

## Data spans

| Half-open unpacked range | Contents |
| --- | --- |
| `[0x0f1a88, 0x0f1aa0)` | Run pointer, setup status and diagnostic pointers. |
| `[0x19d3ac, 0x19d3b0)` | Numeric veneer target pointer. |
| `[0x1f1c4, 0x1f1c8)` | Zero float for the numeric worker's zero-accumulator branch. |
| `[0x1f1f0, 0x1f1f8)` | Two pointers used in the numeric worker's layout diagnostic. |
| `[0x20730c, 0x207320)` | NUL-terminated `op_depth_conv1_init` diagnostic name. |

The five ranges add **60 typed bytes**. The registration descriptor, its display name and the three setup diagnostic strings were already counted elsewhere. Run `python3 -B analysis/verify_xip_depth_conv1_operator.py unpacked.bin` (Capstone 5). It checks the pinned image and synthetic arithmetic without running firmware or inspecting model data.
