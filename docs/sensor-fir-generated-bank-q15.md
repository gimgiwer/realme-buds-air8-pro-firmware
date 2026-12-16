# Sensor FIR: reversal and Q15 conversion of the generated 320-word bank

English | [Русский](sensor-fir-generated-bank-q15.ru.md) · [Separate 240-tap banks](sensor-fir-quantization.md) · [Separate 160-tap updates](sensor-fir.md) · [Local inverse-transform layout](sensor-aec-tap-extraction.md)

A local generator in **1.1.0.90** takes the first **320 words** of its inverse-transform output, reverses that slice, then turns it into 320 signed halfwords with a separate reconstruction scale. The reversal is of the selected prefix, not of all 512 words. The arithmetic below describes a finite positive-peak block, not a reconstruction of actual microphone input or a stock filter loaded into hardware.

## From 512-word inverse output to 320-word bank

The object keeps a 512-word real-transform plan at `F+0x164`, requested at `0x004c3c4c..0x004c3c5a`. The generator reads that plan at `0x004c1e70`, retains it at `0x004c1f76` and passes it to the inverse call `0x004c2ba2 → 0x0054f4e0`. It forms the local output address **`0x20322388`** at `0x004c2b94/0x004c2b9a`. The rest of the preceding generator is outside this pass.

Starting at `0x004c2c32`, the source pointer is set to the output base plus 1,200 bytes (word 300). The first group copies words 319 down to 300. At `0x004c2d20..0x004c2d2e`, the source backs up by 80 bytes and the destination position advances by 80 bytes. There are 16 groups of 20 words, so they copy exactly:

```text
for j in 0..319:
    reversed[j] = inverse_output[319-j]
```

The ascending destination is pointed to by `F+0x95c`, whose direct request at `0x004c3c40..0x004c3c48` is 320×4 bytes. Word 320 of the inverse output and all later words are outside this copy and the subsequent peak scan. This does not reorder the original inverse output buffer itself.

## Peak, reciprocal and signed halfwords

The zero word read at `0x004c247a` supplies the positive-zero seed carried in S16 to the peak scan. At `0x004c2d3c..0x004c2eae`, the peak scan advances by ten floats per iteration and stops at 1,280 bytes. Its magnitude comparisons retain the largest absolute value across the reversed slice. From `0x004c2eb8` one rounded reciprocal is shared by the conversion loop, which writes to the halfword array pointed to by `F+0x168`. That array's 640-byte request is at `0x004c3c60..0x004c3c6a`.

```text
peak = max(0, abs(reversed[0]), ..., abs(reversed[319]))
r = R32(1 / peak)
for j in 0..319:
    u = R32(reversed[j] * 32768)
    v = R32(u * r)
    q[j] = saturate_i16(truncate_toward_zero(v))
scale = R32(peak * 2^-15)
```

The ordered multiply, truncate and saturate operations are at `0x004c2ec8..0x004c2ee8`. The floating reconstruction scale is stored **separately** at `F+0x17c` by `0x004c2eea..0x004c2ef2`. This is a different bank from the earlier 240-word initializers and does not by itself establish an update to the 160-tap coefficient bank.

## Finite synthetic example

Take an artificial inverse output with word 319 equal to `0x3e99999a` (about +0.3), word 318 equal to `0x39100000`, word 0 equal to the negative peak, and word 320 equal to 2.0. All other words are zero. The excluded 2.0 does **not** enter the normalizer. The peak is `0x3e99999a`, its rounded reciprocal is `0x40555555`, and the reconstruction scale is `0x3719999a`.

| Reversed index | Source word | Signed halfword |
|---:|---|---:|
| 0 | `0x3e99999a` | 32767 |
| 1 | `0x39100000` | 15 |
| 319 | `0xbe99999a` | −32768 |

For index 1, the native multiply by the rounded reciprocal gives `0x41700000` (15.0) before truncation. Using direct division by the peak instead gives `0x416fffff` (just below 15) and truncates to 14. This tests instruction order, not a coefficient read from the product.

## Checked file spans

The positive-zero peak seed is `[0x1e9aec,0x1e9af0)`. The two scale words occupy `[0x1ea784,0x1ea78c)` in order: `0x47000000` (32768) and `0x38000000` (2⁻¹⁵), directly loaded at `0x004c2ebc` and `0x004c2eea`. These spans add **12 documented bytes**, not a new code root. The [offline checker](../analysis/verify_sensor_fir_generated_bank_q15.py) checks the source-to-destination ordering, literal loads and finite arithmetic against the pinned image without running firmware.
