# Sensor FIR: peak-normalized 240-tap quantization

[Русский](sensor-fir-quantization.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence](byte-evidence.md)

Static reconstruction from unpacked firmware **1.1.0.90**. This follows the initializer of the two 240-coefficient banks used by the [FIR profile selector](sensor-filter-parameter-bounds.md), not the separate [160-tap LMS update](sensor-fir.md). Three new half-open spans identify 20 literal bytes. No coefficient payloads are reproduced, and no firmware was run.

See also: [Sensor FIR signal staging](sensor-fir-signal-path.md).

See also: [Sensor FIR: full convolution and retained prefix](sensor-fir-coefficient-convolution.md).

## Reconstructed operation

The initializer scans exactly 240 binary32 coefficients to find their peak magnitude, then makes one reciprocal for the block. Each coefficient is multiplied by **32768**, multiplied by that reciprocal, truncated to a signed integer and saturated to a signed halfword. Separately it stores **peak / 32768** as the reconstruction gain.

The following pseudocode covers finite inputs with positive peak and representable intermediate values. The named source starts at the input of this conversion, not the original acoustic calibration data.

```c
float peak = 0.0f;
for (int i = 0; i < 240; ++i)
    peak = max(peak, abs(source[i]));

float inv_peak = 1.0f / peak;
for (int i = 0; i < 240; ++i) {
    float scaled = source[i] * 32768.0f;
    output[i] = sat16(trunc_s32(scaled * inv_peak));
}
*reconstruction_gain = peak * (1.0f / 32768.0f);
```

Multiplication order is significant for binary32 rounding. For a synthetic vector with entries `[0.25, −0.5, 0.5]` and all other entries zero, the three output halfwords are `[16384, −32768, 32767]` and the saved gain is `2^-16`. The peak negative halfword fits exactly; the positive endpoint saturates. This example tests the formula, not the device.

## What the instructions establish

| Stage | Thumb evidence |
| --- | --- |
| Peak scan | `0x004c329c` sets the peak to zero. The first loop loads 12 successive floats per iteration and advances by `0x30` bytes; at `0x004c345e/0x004c3462` it stops at `0x3c0` bytes, or 20 groups. |
| Maximum by magnitude | At `0x004c32b2..0x004c32d6`, the first comparison chooses the sample or its negation; the second chooses the old peak or the selected magnitude. `VMRS` transfers floating-point flags between these comparisons and selections. [Arm's VSEL definition, §C2.4.471](https://community.arm.com/cfs-file/__key/communityserver-discussions-components-files/471/DDI0553B_5F00_y_5F00_armv8m_5F00_arm.pdf#page=1385) explains that the condition reads APSR, so the intervening `VCMP` does not replace the flags already transferred there. |
| Reciprocal and output | `0x004c346e` divides 1 by the peak. With count 240, `0x004c3490..0x004c34b0` reads one float, applies both multiplications, uses `VCVT.S32.F32` and `SSAT #16`, and stores one halfword per iteration. |
| Reconstruction scale | `0x004c34b2..0x004c34be` reads `2^-15`, multiplies by the peak and saves the result. The later FIR routes use the corresponding saved gains `F+0x98` and `F+0xe4` separately from their sample-width shifts. |

| Source pointer in context | Output pointer / saved gain | Reciprocal / halfword loop / gain store |
| --- | --- | --- |
| `F+0x90` | `F+0x94 / F+0x98` | `0x004c346e / 0x004c3490 / 0x004c34be` |
| `F+0xd4` | `F+0xe0 / F+0xe4` | `0x004c3852 / 0x004c385c / 0x004c3884` |
| `F+0xd0` | `F+0xd8 / F+0xdc` | `0x004c3a62 / 0x004c3a6c / 0x004c3a96` |

The first two rows supply the selectable descriptors. The third is a separate initializer with the same arithmetic; the table does not imply a third selector setting. This reconstructs the initialization math and scale, not the source coefficients or an active ANC mode.

## Exact literal spans

| Unpacked range | Confirmed values and readers |
| --- | --- |
| `[0x1ea818, 0x1ea81c)` | Zero for the first peak scan; `0x004c329c`. |
| `[0x1eac90, 0x1eac9c)` | 32768, 2⁻¹⁵ and zero; `0x004c3472`, `0x004c34b2`, `0x004c368a`. |
| `[0x1eb0ac, 0x1eb0b0)` | Zero for the third peak scan; `0x004c3894`. |

No new instruction roots were proposed. Run `python3 analysis/verify_sensor_fir_quantization.py unpacked.bin` for the instruction, literal, synthetic arithmetic and image SHA-256 checks.
