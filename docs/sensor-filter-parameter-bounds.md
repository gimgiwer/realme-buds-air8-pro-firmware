# Sensor FIR: initialized filter profile selector

[Русский](sensor-filter-parameter-bounds.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence](byte-evidence.md)

Static evidence from unpacked **1.1.0.90**. Sensor segment 2 maps file offset `0x1e0ca0` to `0x20300140`. This pass types one half-open four-byte span, **`[0x1e75d4, 0x1e75d8)`**, with two confirmed readers. No device or firmware was executed.

See also: [Sensor FIR quantization and state](sensor-fir-quantization.md).

## Which FIR descriptor is selected

The word at `0x20306a74` is initialized to **1** in this image. The FIR-LMS routine constructs that address at `0x004c4ebe/0x004c4ec2` and `0x004c4ff0/0x004c4ff4`, reads a full word at `0x004c4ec6` and `0x004c4ff8`, and compares with zero. Nonzero runs the filter at context offset `F+0xec` (`0x004c5034/0x004c503e`); zero uses `F+0xb0` (`0x004c565a/0x004c5664`). Both call the same signed-halfword filter wrapper `0x004c12a8`. The stored value does not identify a user-facing ANC mode or prove the word cannot change at runtime.

The initializer passes **240 coefficients** to both descriptors, using different runtime coefficient arrays and state buffers. At `0x004c34f4..0x004c3506`, `F+0xb0` takes the pointer in `F+0x94` and its saved state allocation in `F+0xac`. At `0x004c3aa8..0x004c3aba`, `F+0xec` takes the pointer in `F+0xe0` and its saved state allocation in `F+0xe8`. The common initializer `0x004c1080` stores a halfword tap count at descriptor `+0`, a state pointer at `+4` and a coefficient pointer at `+8`. Its normal setup clears `2 × (tap_count + block_length)` bytes at `0x004c1090..0x004c109c`. These counts do not describe the separate [160-tap LMS coefficient update](sensor-fir.md).

## Paired scaling around the halfword filter

For the positive-length sample loops below, both paths truncate a float to a signed integer, divide it toward zero and saturate the result to signed 16 bits. They then reconstruct floats from the filtered halfwords. The [earlier ANC pass](sensor4-anc-constants.md#fir-power-and-sample-scale) identified the two scale literals; the selector now ties them to these specific routes.

| Initialized word | Input conversion | Filter descriptor | Output conversion |
| --- | --- | --- | --- |
| Nonzero (stored **1**) | Divide by **8** then signed saturation at `0x004c5012..0x004c5026` | `F+0xec`, call at `0x004c503e` | Multiply by **2¹⁸** and gain `F+0xe4` at `0x004c5106..0x004c512c` |
| Zero | Divide by **256** then signed saturation at `0x004c5638..0x004c564c` | `F+0xb0`, call at `0x004c5664` | Multiply by **2²³** and gain `F+0x98` at `0x004c5742..0x004c5766` |

The powers-of-two ratios alone are equal: `2¹⁸ / 8 = 2²³ / 256 = 2¹⁵`. The coefficients, gains, truncation and saturation are separate, so these routes need not produce equal output. Neither shift establishes the bit depth of a sensor input or the Bluetooth stream.

## Scope of the classification

A bounded scan of reachable sensor instructions for direct references into `[0x1e5700, 0x1e6eac)` confirmed already typed ANC reference points and existing nominal DSP diagnostics, but did not substantiate another numeric filter preset in that interval. No additional ranges there were typed. The four-byte selector above is the only new annotation; no new instruction roots were proposed.

Run `python3 analysis/verify_sensor_filter_parameter_bounds.py unpacked.bin` for the read-only SHA-256, branch, descriptor and fixed-point scaling checks.
