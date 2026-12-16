# Sensor Tonly: complex weight ratio and low-band average

English | [Русский](sensor-tonly-ratio-aggregation.ru.md) · [Transfer estimator](sensor-aec.md) · [Base-10 helper](sensor-base10-approximations.md) · [Nearest-reference selection](sensor-tonly-nearest-reference.md)

Stock **1.1.0.90** calculates a low-band Tonly value from **two runtime adaptive coefficient arrays**, not the FFTs of input audio. The getter takes the magnitude of a complex quotient per bin, then averages three separately transformed values for the observed 32,000/512 setup. It takes the log before averaging. This describes the compiled finite calculation, not a measured frequency response or a confirmed mode choice.

## Interior quotients, not direct magnitude division

The getter at `0x004c1aa0` loads the two training objects from `T+0x2c/+0x30`. Both calls to `0x0054eb00` return the adaptive coefficient pointer at `A+0x40`. Call the first complex coefficient `a + ib` and the second `c + id`. With finite normal operands and nonzero denominator, the separate instructions at `0x004c1af8..0x004c1b52` compute:

```text
den = R32(R32(c*c) + R32(d*d))
re  = R32(R32(R32(a*c) + R32(b*d)) / den)
im  = R32(R32(R32(b*c) - R32(a*d)) / den)
mag = sqrt32(R32(R32(re*re) + R32(im*im)))
```

The two divisions each round before the final two squares, sum and square root. In exact arithmetic the result equals `abs(first) / abs(second)`, but substituting that expression with a different floating-point operation order is not bit-exact. With first pair (0.25, 0.5) and second (0.25, 1.5), the quotient words are `0x3eb3e453` and `0xbddd67c9`. The magnitude is `0x3ebc3706`, while one rounding of the exact mathematical magnitude ratio would give `0x3ebc3707`.

The loop takes length N from `T+8`. With N=512 the main loop advances by four bins at a time through **1–252**; the three-bin tail at `0x004c1c58..0x004c1d8e` writes **253–255**. It reads word pairs `(2k−1, 2k)` for bin k, from (1, 2) through (509, 510), writing one magnitude per bin to the array pointed to by `T+0x34`. The real endpoints at packed indices 0 and 511 are outside this calculation.

## The average actually used

The constructor at `0x004c1730..0x004c174e` computes the lower and upper bin indices by signed integer division, storing them at `T+0x38/+0x3c`. With positive configured rate 32,000 and N=512, `floor(200×N/32000)=3` and `floor(400×N/32000)=6`. The upper index is **exclusive**. Thus the three selected centers are 187.5, 250 and 312.5 Hz. The first is below 200 because the lower index is floored, not rounded up.

At `0x004c1dac..0x004c1dda`, the code walks bins 3, 4 and 5 in order. It applies the firmware's approximation at `0x0054f12c` to each magnitude, multiplies by 20, and accumulates the binary32 results from zero. It divides by `hi − lo` only after summing. The exact ideal logarithm is not substituted for the [checked approximation](sensor-base10-approximations.md).

For a synthetic flat denominator coefficient (3, 4) and the following three numerator coefficients, the individual scaled terms are:

| Bin | First coefficient (re, im) | Magnitude | Rounded output of `20 × firmware_log` |
|---:|---|---:|---|
| 3 | (−2, 1.5) | 0.5 | `0xc0c0a8e0` |
| 4 | (4, −3) | 1 | `0xb770d2f2` |
| 5 | (−6, −8) | 2 | `0x40c0a8a4` |

The sum is `0xb8340000`; the returned average is `0xb7700000` (about −0.0000143051), not exactly zero as the unrounded ideal logs would give. Applying the same firmware approximation to the rounded arithmetic mean of the three magnitudes instead would give `0x3fab49a1` (about +1.3381845). This is an arithmetic comparison with artificial coefficients, not a measured Tonly result. Mapping a scalar result to reference candidates is a [separate decision](sensor-tonly-nearest-reference.md).

## Checked file span

The two direct references at `0x004c1da6` and `0x004c1dcc` load the same positive-zero word in `[0x1e95f4,0x1e95f8)`. This newly types **4 bytes** and adds no code root. The [offline checker](../analysis/verify_sensor_tonly_ratio_aggregation.py) checks the finite quotient, packed indices, low-band reduction, existing log constants and the synthetic examples against the pinned image without running firmware.
