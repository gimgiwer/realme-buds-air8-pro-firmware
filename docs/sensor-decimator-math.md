# Sensor decimator: float biquads, integer adapters and sample selection

[Русский](sensor-decimator-math.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence](byte-evidence.md)

Static evidence from unpacked **1.1.0.90**. This follows the previously traced [mode-4 decimator](sensor4-anc-constants.md#proven-pcm-decimator-entry) into its actual filtering and selection loops. Four new half-open data spans total **138 bytes**. No target code was executed.

See also: [Sensor biquad fallback at half the sample rate](sensor-biquad-nyquist-fallback.md).

See also: [Sensor sample expansion and filter order](sensor-rate-expansion.md).

## Mode 4 uses float samples

In the event path, `0x004c989c/0x004c98a0` loads the input count from the event context and calls the adapter. The previously traced configuration supplies 240 scalar inputs, selector 32, one lane and factor 2. At `0x004d2900` the adapter's decimator calls `0x0054b0ec` **before** any group selection. The width-32 worker loads, multiplies and stores each word as **binary32** in place (`0x0054b12c..0x0054b140`); it does not convert it from a 32-bit integer. It passes the same float pointer as source and destination to the biquad worker at `0x0054b1e6`.

The other widths reach the same float kernel through scratch space. Selector 16 loads signed halfwords at `0x0054ad74`, and selector 24 converts a signed word to float at `0x0054af74..0x0054af84`. After filtering, both use `VCVTA.S32.F32` (nearest integer, ties away from zero); see [Armv8-M, §C2.4.331](https://community.arm.com/cfs-file/__key/communityserver-discussions-components-files/471/DDI0553B_5F00_y_5F00_armv8m_5F00_arm.pdf#page=1090). They then apply signed saturation to 16 or 24 bits (`0x0054aece..0x0054aeda`, `0x0054b0c2..0x0054b0ce`). The 24-bit values occupy **four-byte signed words**, not packed three-byte samples. These selectors describe internal input formats, not the Bluetooth or physical microphone format.

## Filter recurrence and stored state

At `0x00541404`, a lane's descriptor holds section count and pointers to state and coefficients at `+0/+4/+8`. The float kernel reads five coefficients at `0x0054143c..0x0054144c` and four delay floats at `0x00541450..0x0054145c`. With the [stored preset order](sensor0-numeric-math.md#exact-filter-preset-fields) `[a1,a2,b0,b1,b2]`, the runtime row is `[b0,b1,b2,−a1,−a2]`. The operations at `0x0054146c..0x00541484` implement the direct-form I relation:

```text
y[n] = b0*x[n] + b1*x[n-1] + b2*x[n-2] - a1*y[n-1] - a2*y[n-2]
```

The [Arm CMSIS-DSP reference](https://arm-software.github.io/CMSIS-DSP/v1.14.4/group__BiquadCascadeDF1.html) uses the same direct-form I terminology and state order; this is not evidence that the firmware uses CMSIS-DSP.

The state saved at `0x0054154e..0x0054155a` is `[x[n], x[n−1], y[n], y[n−1]]` at the end of the processed block. The worker advances state and coefficients by 16 and 20 bytes respectively and feeds each section's output into the next (`0x0054155e..0x0054156a`). The single-lane loop processes four samples at a time plus a remainder; the other path uses a stride of `lane_count * 4` bytes (`0x005415b0/0x00541616`). In the wrapper the lane descriptors advance by 12 bytes and the per-lane count is the integer quotient `scalar_count / lane_count` (`0x0054b1c8..0x0054b1e6`).

The shared initializer multiplies the preset's second header float by ≈0.05 (`0x0054aac8/0x0054aad6`) and calls `0x0054f0a4`. Its local words include log₂(10), −126 and 2²³. The helper forms a binary32 exponent/mantissa encoding from a rational approximation and ends with an unsigned conversion whose bits are then used as float. Evaluating that arithmetic at the mode-4 preset's stored gain field **0** gives **1.0**, which the initializer saves at context `+0x14`. This is a fixed initializer value, not measured output gain.

## What decimation keeps

The width-32 selector advances the source by `factor * lane_count` scalar words and the output by `lane_count` (`0x004d2910..0x004d2946`). The single-lane remainder copies the **first** filtered word, then follows this stride. For the 240-word factor-2 event case the retained zero-based indices are **0, 2, …, 238**, giving 120 outputs. The filter still runs on all 240 inputs, retaining its state across blocks; evaluating it only on every second input would give a different result.

As a check on the coefficient interpretation, evaluating the four verified factor-2 sections as an ideal cascade at 32 kHz gives the following steady-state **relative to DC**, rounded to two decimals. This is a calculation from binary32 coefficients, not a hardware recording, a filter error bound or a measurement of the listening path.

| Input frequency | Ideal relative magnitude |
| ---: | ---: |
| 4 kHz | +0.00 dB |
| 8 kHz | −28.74 dB |
| 10 kHz | −63.06 dB |

## Exact new data spans

| Unpacked range | Proven use |
| --- | --- |
| `[0x1d3d94, 0x1d3dc4)`, `[0x1d3dc4, 0x1d3dd3)` | NUL-terminated block-length diagnostic and `eq_arm_process` name referenced by `0x0054aee8/0x0054aeea`. |
| `[0x1d7fac, 0x1d7fcc)` | Eight binary32 literals read by the initializer's exponential helper. The [separate 0.05 literal](sensor-biquad-nyquist-fallback.md#checked-file-spans) is now typed after a correction to the instruction walk. |
| `[0x1e6531, 0x1e655c)` | Shared NUL-terminated block-length diagnostic used by the 24- and 32-selector workers. |

The workers require an exact match to the initialized scalar count (`context+0xc`), not just an upper limit. Marking the known terminal diagnostic calls at `0x0054aeee`, `0x0054b0e8` and `0x0054b1fc` removes **66** false fallthrough candidate bytes in sensor segment 0, with no added roots or other sensor-code changes.

Run `python3 analysis/verify_sensor_decimator_math.py unpacked.bin` to check the numeric model, recorded references and image SHA-256 without executing the firmware.
