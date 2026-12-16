# Sensor capture AEC: float scaling and residual rounding

English | [Русский](sensor-aec-capture-numeric-contract.ru.md) · [Shared AEC core](sensor-aec.md) · [AEC workspace geometry](sensor-event-aec-workspaces.md) · [Sensor stream PCM boundaries](sensor-stream-pcm-contract.md)

Stock **1.1.0.90** has a float conversion boundary around the Sensor capture echo canceller. It scales both inputs by 1/256, rounds only the residual returned by the core to an integral float, then multiplies it by 256. The saved residual spectrum is computed before that output quantization. These are local buffer units, not an external PCM bit depth or a measured acoustic effect.

## One count and three float buffers

The ordinary constructor call at `0x0054a032..0x0054a03a` supplies **32,000** and **240**. Setup at `0x0054a8f0` saves the frame count at capture wrapper `C+8`; the same count reaches the core through `0x0054a900..0x0054a906` and is stored at `A+0x10` in `0x0054ba8c`. The latter constructor also receives one partition and a zeroed option record. The local wrapper shifts the count left by two and requests three separate **960-byte** float buffers at `0x0054a90e..0x0054a92c`.

| Capture wrapper slot | Ordinary meaning |
|---|---|
| `C+4` | Core object A |
| `C+8` | 240 scalar samples per buffer |
| `C+0xc` | Scaled desired input |
| `C+0x10` | Scaled reference input |
| `C+0x14` | Returned integral-float residual, before rescaling |

The constructed wrapper pointer is saved in slot `0x2031a374` at `0x0054a03e..0x0054a042`. The [capture caller](sensor-aec.md#two-different-uses-of-the-same-core) loads this same slot at `0x0054a2f8..0x0054a2fe`. When the stored mode class equals **2**, `0x0054a2f2..0x0054a300` takes lane 1 as both the desired input and output and lane 3 as the reference. The adapter first copies both source lanes into its private float buffers, then calls the core; it overwrites lane 1 only after the core returns. This does not assign physical identities to either lane.

## Pre-quantization state and outward sample

At `0x0054a9f0` the adapter loads binary32 `0x3b800000` (1/256); the separate multiply/store pairs at `0x0054aa0a..0x0054aa20` stage both inputs. The call at `0x0054aa32` then supplies the two scaled buffers and the private output buffer to `0x0054d120`.

The core subtracts its predicted sample from the scaled desired sample at `0x0054dd8a` and stores the binary32 difference at `0x0054dd92`. Its forward transform at `0x0054df20` writes to the spectrum pointed to by `A+0x38`. Only **after** this call does `0x0054df60..0x0054dfa2` apply nearest-integral **ties away from zero** (`VRINTA.F32`), then truncate to an integral float (`VRINTZ.F32`), which does not further change a finite integral value. These operations are on output copies, not a rewrite of the saved spectrum. The ordinary 240-sample path emits 60 groups of four.

Finally `0x0054aa3a` loads binary32 `0x43800000` (256), and `0x0054aa44..0x0054aa94` multiplies each returned float and stores it in the destination lane. For ordinary finite samples, this boundary can be written as:

```text
D[i] = R32(desired[i] / 256)
X[i] = R32(reference[i] / 256)
e[i] = R32(D[i] - prediction[i])
saved_error_spectrum = FFT(padded(e))
q[i] = truncate_integral_float(ties_away_integral_float(e[i]))
out[i] = R32(q[i] * 256)
```

Here `prediction` is already in the core's units. There is no integer PCM conversion in these loads, rounds and stores. The nearest-integral decisions have a step of 256 in the rescaled residual units, not 256 units of the raw input to the whole stateful filter.

## Finite examples, independent of the predictor

For a single artificial sample, take desired 384.0625 and reference −130.25. The two scaled input words are `0x3fc00800` and `0xbf024000`. If we prescribe a prediction of 0.000244140625 in core units, the binary32 subtraction gives 1.5 (`0x3fc00000`). That value is the input to the history transform; the output path takes 2.0 and stores 512 (`0x44000000`). This is a staged arithmetic test, not a simulated adaptive prediction.

| Core residual before rounding | Rescaled without rounding | Actual rounded/rescaled value |
|---|---|---|
| `0x3effffff`, just below +0.5 | `0x42ffffff` | +0, `0x00000000` |
| `0x3f000000`, +0.5 | `0x43000000` | +256, `0x43800000` |
| `0x3f000001`, just above +0.5 | `0x43000001` | +256, `0x43800000` |
| `0xbeffffff`, just above −0.5 | `0xc2ffffff` | −0, `0x80000000` |
| `0xbf000000`, −0.5 | `0xc3000000` | −256, `0xc3800000` |
| `0xbf000001`, just below −0.5 | `0xc3000001` | −256, `0xc3800000` |
| `0x3fc00000`, +1.5 | `0x43c00000` | +512, `0x44000000` |
| `0xbfc00000`, −1.5 | `0xc3c00000` | −512, `0xc4000000` |

## Checked file spans

The writable-context slot literal occupies `[0x1d2f94,0x1d2f98)`. The two exact scaling words occupy `[0x1d3944,0x1d394c)` in input/output order. The second PC-relative load at `0x0054a2f8` reads an identical pointer from `[0x1d31b4,0x1d31b8)`. A scoped stop at the already established terminal call `0x0054a306 → 0x0054280c` removes the false fall-through classification of this word. The three ranges add **16 documented bytes**, without counting the preceding words or adding a walk entry.

The [offline checker](../analysis/verify_sensor_aec_capture_numeric_contract.py) checks the call and pointer chain, both scales, the output rounds after the transform, and the finite numerical examples on the pinned image without running firmware.
