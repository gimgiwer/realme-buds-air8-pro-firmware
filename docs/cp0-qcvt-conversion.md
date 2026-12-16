# CP0 QCVT: signed 16-bit and binary32 conversion

English | [Русский](cp0-qcvt-conversion.ru.md) · [Local activation selector](xip-codec-worker-labels.md#from-a-local-layer-to-an-activation-routine) · [PReLU and the adjacent activation routes](cp0-prelu-quantization.md)

Stock **1.1.0.90** CP slot 0 includes a QCVT method with two numerical conversions and a separate equal-tag byte copy. This verifies compiled local DSP behavior, not an active preset, negotiated Bluetooth sample format or lossless playback.

## Selector and direction

Selector **1** in the byte table read by the instruction at `0x002090ce` reaches the leaf at `0x00209102`. The leaf reads the odd method pointer `0x00208f0d` from unpacked file offset `0x026250`. Its target `0x00208f0c` compares the source and destination halfword tags at +8. The checked branches load the source element count **N** from +4 and the two sample pointers from +0. The numerical branches both read signed **Q** from destination +`0x0a`, including when the destination is binary32.

| Source → destination tag | Ordinary action | Direct call |
| --- | --- | --- |
| `0x0200` → `0x0403` | Read signed halfwords, convert to binary32, multiply by reciprocal scale. | `0x00208f66` → `0x00201c60` |
| `0x0403` → `0x0200` | Read binary32, multiply by scale, apply a signed half-unit bias, truncate and saturate to signed 16-bit. | `0x00208f8e` → `0x00201b44` |
| Equal tags | Copy **N × (tag >> 8)** bytes, without applying Q or either numerical worker. | `0x00208f36` → `0x002b3014` |

For the equal-tag copy, a five-element request copies **10 bytes** at `0x0200`, or **20 bytes** at `0x0403`. The RAM1 entry tails to the [byte-copy shim](ram1-utilities.md#memory-and-flash-support) at `0x002b0298`. This does not establish overlap handling for that shim. All three ordinary branches return zero from the QCVT wrapper after their calls; that return is not the element count.

## Power-of-two scale and rounding order

Both conversion branches form the integer `1 << (15 − Q)`. For ordinary `0 ≤ Q ≤ 15`, this becomes binary32 gain `2^(15 − Q)`. On the signed-input branch the gain is converted from an **unsigned** integer at `0x00208f56`, then reciprocated at `0x00208f62`. On the binary32-input branch the gain is converted from a **signed** integer at `0x00208f8a` and passed directly. The signed-input vector loads themselves sign-extend the halfwords before conversion to binary32.

```text
scale = 2 ** (15 - Q)

signed16_to_binary32(s):
    inverse = b32(1 / scale)
    return b32(b32(s) * inverse)

binary32_to_signed16(x):
    v = b32(scale * x)
    biased = b32(v + (0.5 if v > 0 else -0.5))
    return sat16(trunc_toward_zero(biased))
```

Here `b32` denotes a binary32-rounded operation. The half-unit bias is a separate floating-point operation, not a rounding-mode change. Both helpers split N into four-element groups and a scalar remainder. Widening reads 8 and writes 16 bytes per group at `0x00201c78..0x00201cd8`, then uses the tail at `0x00201ce6..0x00201cfe`. Narrowing reads 16 and writes 8 bytes per group at `0x00201b60..0x00201c1a`; its remaining elements use the same multiply, bias, truncation and `SSAT #16` at `0x00201c2c..0x00201c5a`. The grouped loads and stores preserve logical element order.

With synthetic **Q=13** input **[−0.375, −0.125, 0, 0.125, 0.375]**, the signed-output path gives **[−2, −1, 0, 1, 2]**. Converting that result back with Q=13 gives **[−0.5, −0.25, 0, 0.25, 0.5]**, not the original values. Each direction covers one quartet and one tail element. At **Q=0**, binary32 **[−1, 1]** narrows to **[−32768, 32767]**. These are host computations, not device samples.

## Checked file span

The half-open range `[0x026250,0x026254)` adds **4 typed bytes**, the method pointer read by the selector-1 leaf. The activation table was already mapped and both numerical helper bodies were already instruction candidates. Adding the checked method as a static entry adds **148 candidate instruction bytes** at `[0x026034,0x0260c8)`, separate from the pointer. Neither the candidate bytes nor the table reads establish that the selector was used on a device.

The [read-only checker](../analysis/verify_cp0_qcvt_conversion.py) pins the stock image and verifies the selector, conversion branches, copy and nominal host examples.

```sh
python3 analysis/verify_cp0_qcvt_conversion.py unpacked.bin
```
