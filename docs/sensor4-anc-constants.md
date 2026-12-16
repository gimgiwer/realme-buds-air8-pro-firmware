# Sensor segment 4: ANC arithmetic and PCM decimation

[Русский](sensor4-anc-constants.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence](byte-evidence.md)

Static evidence from unpacked **1.1.0.90**. Unpacked file ranges are half-open; instruction addresses are even Thumb execution addresses. Ten new ranges cover **148 data bytes** and do not duplicate the [secondary ANC dispatch tables](sensor4-modes.md). The work does not establish hardware behavior.

See also: [Sensor PCM decimator arithmetic](sensor-decimator-math.md).

## FIR power and sample scale

In the [FIR-LMS processor](sensor-fir.md), the paired frame loop squares two raw vectors into accumulated fields `F+0x40/+0x44`. It also forms separate sums with a factor `2^-23` applied **before** squaring (`0x004c4a28/0x004c4a6c/0x004c4a7c`; analogous second lane at `0x004c4a8c/0x004c4a94`). The output at `F+0x20/+0x24` is separate: for positive block length, `0x004c4c42..0x004c4c86` writes `0.7 * previous + 0.3 * sum(scaled_samples²) / block_length` for each vector.

The path at `0x004c4ca0..0x004c4cba` truncates a float to a signed integer, divides by 8 toward zero and saturates to signed 16 bits before storage. Two later paths reconstruct floats from signed halfwords and multiply by the local gain `F+0x98`: the paths at `0x004c4d16..0x004c4d4e` and `0x004c51f8..0x004c5230` first scale the halfword by **2¹⁸** and **2²³**, respectively. These are working-buffer scale choices, not PCM wire widths. The earlier transfer-estimator residual uses a different, **1/32** literal at `0x004c1970`.

| Unpacked range | Confirmed values |
| --- | --- |
| `[0x1e926c, 0x1e9270)` | 1/32 for the transfer-estimator path |
| `[0x1ec510, 0x1ec520)` | 0, 2⁻²³, ≈0.3, ≈0.7 |
| `[0x1ec86c, 0x1ec870)`, `[0x1eccf0, 0x1eccf4)` | 2¹⁸ and 2²³, respectively |

## FIR energy report and conversion literals

At `0x004c5d0c..0x004c5d86`, the processor divides the two accumulated raw powers `F+0x40 / F+0x44`. It reuses the ratio's binary32 encoding to form an approximate base-2 logarithm, scales by ≈3.0103 and stores the result at `F+0x48`. Conditional on positive finite input, the arithmetic fits **10 log₁₀(power ratio)**. It is not a measured noise or attenuation figure. The 100,000 and 10,000,000 constants near it scale separately formatted diagnostic integers, not the energy ratio.

| Unpacked range | Confirmed values and use |
| --- | --- |
| `[0x1ed29c, 0x1ed2a4)` | ≈+0.9 and −0.9, compared against the first extracted coefficient before range handling at `0x004c590e/0x004c5926` |
| `[0x1ed710, 0x1ed730)` | Normal-update coefficient multiplier 8,388,352, five local logarithm constants, and two diagnostic scales |
| `[0x1ed864, 0x1ed868)` | 2⁻²³, read at `0x004c6040` on the signed coefficient diagnostic path |
| `[0x1edd5c, 0x1edd68)` | Two rollback diagnostic scales (100,000 and 10,000) and the rollback coefficient multiplier 8,388,352 |

The **2²³** reconstruction scalar above is not the normal-update/rollback **2²³ − 256** coefficient conversion multiplier. This classifies the literal cells of previously traced update logic without implying a different tap count.

## Secondary ANC spectral weights

In the [320-point secondary FIR spectral path](sensor4-modes.md), the branch at `0x004c791c..0x004c79d6` adds `δ = 0.1 × maximum` to each weight in place and accumulates their sum starting at 1. The loop at `0x004c79fc..0x004c7a6a` then scales each adjusted value by `0.99 / (1 + sum(adjusted weights))`. The spectral power loop is separate: at `0x004c7a9c..0x004c7aca` the first power slot becomes `0.95 * previous + 0.05 * current²`; subsequent complex-bin paths add the two component squares.

In another branch, `0x004c7e9e..0x004c7eca` reads twelve constants. The adaptive-weight loop forms a square root of the ratio of two internal spectral power slots, calls the logarithm-like helper `0x0054f12c` and applies an inline nonlinear approximation (`0x004c7ede..0x004c7f54`). It uses **−0.003** and **+0.003** as arithmetic offsets and adds **0.001** to the denominator before writing the weight (`0x004c7f3a/0x004c7f60..0x004c7f70`). These offsets are distinct from the separate [single-word clamp](sensor2-dsp-tables.md#anc-mode-references-and-local-clamp).

| Unpacked range | Confirmed values |
| --- | --- |
| `[0x1ef1f0, 0x1ef200)` | Four binary32 literals for weight normalization and power smoothing |
| `[0x1ef9ec, 0x1efa1c)` | Twelve binary32 literals for adaptive weighting, including zero and the three offsets |

## Proven PCM decimator entry

The [ordinary resampler constructor](sensor0-numeric-math.md#resampler-selector-and-constructor) builds odd callback pointer `0x004d27f9` at `0x0055767c/0x00557682` in the checked mode-4 branch and stores it at `0x00557720`; the event adapter `0x004d2b44` dispatches that stored callback. The verified entry `0x004d27f8` tests width selectors 16/24/32 and calls `0x0054ad34`, `0x0054af34`, or `0x0054b0ec` before selecting groups with stride `factor × lane_count`. The 24 and 32 branches both address four-byte lanes; this is not a claim about active device format.

Adding only that typed callback root to the baseline walk adds **836 candidate instruction bytes** in `[0x1fa004, 0x1fa34e)` across four runs, with no removals and no segment 0 change. The three two-byte holes and the final two bytes before the adapter are not assigned from this result.

Run `python3 analysis/verify_sensor4_anc_constants.py unpacked.bin` for read-only digest, numeric and instruction-reference checks.
