# Sensor FIR: calibrated gain replay and separate target deltas

English | [Русский](sensor-fir-calibrated-gain-replay.ru.md) · [FIR controls](sensor-fir-stage-config.md) · [Base-10 approximations](sensor-base10-approximations.md) · [Biquad coefficient layout](sensor-biquad-design.md)

Stock **1.1.0.90** has two local amplitude-to-gain calls that compose its approximate logarithm and exponent, and a different helper that applies a **change in target** instead. The direct amplitude calculation is close to dividing by 512, but not identical. A synthetic input of 512 makes this visible: the gain is slightly above 1, whereas repeating the same target in the delta helper gives exactly 1. This is coefficient arithmetic, not measured output gain.

See also: [Sensor FIR: 320 reversed taps and quantization](sensor-fir-generated-bank-q15.md).

## Initialization and later calibration write

The source of the initialization triplet is copied to `0x2031a378` through the load and copy at `0x00549fc8..0x00549fde`. The start path passes that pointer on the stack at `0x0054a076`, and the FIR constructor reloads it at `0x004c302e`. At `0x004c3152..0x004c3182`, it reads words +4 and +8 as floats. The first of those two goes to the filter pointed to by `F+0x7c`; the other goes to the filter pointed to by `F+0x78`.

The separately checked [bit-6 update](sensor-fir-stage-config.md) supplies a triplet at controller B+0x2c through `0x004c0748..0x004c0750`. Its helper at `0x004c66d4` copies all three words to `F+0x960`, then in `0x004c66ea..0x004c6722` repeats the same multiplier calculation for the second and third words with the same destination ordering. The first triplet word does not feed either multiplier. Both paths use `0x004c6b6c` to multiply the three existing numerator coefficients in the first row pointed to by filter+0x20. Neither rewrites that row's feedback words or applies gain to the rest of the cascade.

## Round-trip arithmetic versus a stored target

Let `R32` round each operation to binary32. The log and exponent are the [native approximations](sensor-base10-approximations.md) at `0x0054f12c` and `0x0054f0a4`. For positive finite input amplitude and ordinary finite targets:

```text
calibration_gain(amplitude):
    x = R32(amplitude * (1/512))
    level = R32(20 * LogApprox(x))
    return ExpApprox(R32(level * binary32(0.05)))

target_delta_gain(old, requested):
    delta = R32(requested - old)
    return ExpApprox(R32(delta * binary32(0.05)))
```

Unlike the calibration calls, the separate bit-7 path at `0x004c072a..0x004c0730` supplies the scalar target through `0x004c1e02` to `0x004c6bac`. That helper reads the old target from filter+0xc, subtracts it from the request at `0x004c6bba` and applies the resulting factor to the first three coefficients. It saves the requested target at `0x004c6bf6` after multiplying. The saved field is a target, not a reconstruction gain or a copy of the input amplitude.

## Finite synthetic checks

| Amplitude | After /512 | 20 × approximate log | Exponent argument | Calibration gain |
|---:|---|---|---|---|
| 256 | `0x3f000000` | `0xc0c0a8e0` | `0xbe9a20b3` | `0x3f000080` |
| 512 | `0x3f800000` | `0xb770d2f2` | `0xb540a8c2` | `0x3f800080` |
| 1024 | `0x40000000` | `0x40c0a8a4` | `0x3e9a2083` | `0x40000080` |

For a numerator word initially equal to 1, one application of the 512 example gives `0x3f800080` (1.0000152588); applying that multiplier twice to the same evolving word gives `0x3f800100` (1.0000305176). These are staged examples, not evidence that the controller repeats the call.

For the target-delta helper, an old target 0 and requested +6 give factor `0x3fff6540`; requesting +6 again from the already saved +6 gives `0x3f800000`. A separate change from +6 to −6 gives `0x3e809b80`. This distinguishes the requested target from an absolute factor applied again on every call.

## Checked file spans

| Half-open range | Word | Direct reader |
|---|---|---|
| `[0x1d2f70,0x1d2f74)` | Init triplet pointer `0x2031a378` | `0x00549fc8` |
| `[0x1ea814,0x1ea818)` | Init normalization `0x3b000000` | `0x004c3156` |
| `[0x1edf34,0x1edf38)` | Update normalization `0x3b000000` | `0x004c66ee` |
| `[0x1ee3b4,0x1ee3b8)` | Calibration exponent scale `0x3d4ccccd` | `0x004c6b6e` |
| `[0x1ee40c,0x1ee410)` | Target-delta exponent scale `0x3d4ccccd` | `0x004c6bbe` |

This adds **20 directly described bytes** and no code root. The [offline checker](../analysis/verify_sensor_fir_calibrated_gain_replay.py) checks the call sites, row stores, operands and finite examples against the pinned image without running firmware.
