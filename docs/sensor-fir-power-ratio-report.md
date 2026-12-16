# Sensor FIR inline power-ratio report

English | [Русский](sensor-fir-power-ratio-report.ru.md)

The paired FIR frame loop accumulates two raw powers at `F+0x40` and `F+0x44`; these are distinct from the smoothed, scaled powers at `F+0x20` and `F+0x24` in the [Sensor FIR constants](sensor4-anc-constants.md). On the traced reporting branch, `0x004c5d0c` loads the numerator, `0x004c5d10` loads the denominator, `0x004c5d16` divides them, and `0x004c5d86` stores the resulting **approximation** at `F+0x48`. The finite positive, normal ratio is the scope here. This local value is not a measured noise or attenuation figure.

## Separate rounding and the two uses of the quotient

At `0x004c5d2e`, the quotient's unchanged binary32 word is copied to an integer register. At `0x004c5d32` the floating register's same word is read as an **unsigned integer** and converted to binary32; it is not an integer conversion of the numerical quotient. Separately, `0x004c5d36` replaces bits 23–31 of the integer copy with exponent field 126 and sign zero, giving a mantissa in [0.5, 1). The six constants below feed separately rounded multiply, add and divide operations in `0x004c5d40..0x004c5d82`.

| Name | Load site | Unpacked file offset | binary32 word |
| --- | --- | --- | --- |
| Bit scale | `0x004c5d4c` | `0x1ed70c` | `0x34000000` |
| Denominator bias | `0x004c5d1a` | `0x1ed714` | `0x3eb444f9` |
| Linear mantissa factor | `0x004c5d58` | `0x1ed718` | `0xbfbfbf75` |
| Rational numerator | `0x004c5d1e` | `0x1ed71c` | `0xbfdce9a3` |
| Additive offset | `0x004c5d22` | `0x1ed720` | `0xc2f87377` |
| Final scale | `0x004c5d6c` | `0x1ed724` | `0x4040a8c2` |

```text
p = R(numerator_power / denominator_power)
u = bitcast_u32(p)
m = bitcast_f32((u & 0x007fffff) | 0x3f000000)
x = R(R(R(u) * bit_scale) + offset)
y = R(m * mantissa_factor)
z = R(rational_numerator / R(m + denominator_bias))
F.report = R(R(R(x + y) + z) * final_scale)
```

Here `R` rounds once to nearest binary32, ties to even, in the checker's software model. The final scale is approximately 3.0103; the equation approximates 10 log₁₀ of the raw power ratio. It is not bit-equivalent to the separately traced [base-10 log helper](sensor-base10-approximations.md) followed by a multiplication by ten.

| Synthetic powers | Quotient word | Stored approximation word |
| --- | --- | --- |
| 1 : 4 | `0x3e800000` | `0xc0c0a8d1` |
| 1 : 2 | `0x3f000000` | `0xc040a8e0` |
| 1 : 1 | `0x3f800000` | `0xb6f0d2f2` |
| 2 : 1 | `0x40000000` | `0x4040a8a4` |
| 4 : 1 | `0x40800000` | `0x40c0a8b1` |
| 3 : 7 | `0x3edb6db7` | `0xc06b871e` |

Unity therefore gives about −0.000007177, not exact zero. The separate log helper followed by multiplication by ten gives `0x40c0a8b2` on 4 : 1, one binary32 step above the inline result. These are synthetic inputs to the software reconstruction and say nothing about actual microphone powers.

## Checked file span

The [verifier](../analysis/verify_sensor_fir_power_ratio_report.py) checks the pinned unpacked image, machine operands, literal words and finite synthetic fixtures. Only the bit-scale word `[0x1ed70c,0x1ed710)` is newly classified; the other five words are already mapped. The bounded walker stops at the two calls `0x004c5e94` and `0x004c5ea6` into the known terminal path `0x00543298` described in the [Sensor runtime notes](sensor0-runtime.md). Neither call returns into the adjacent pool. No firmware was executed.
