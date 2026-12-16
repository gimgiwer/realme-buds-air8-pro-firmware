# Sensor resampler: hold and biquad response

[Русская версия](sensor-resampler-response.ru.md)

Calculation from the stock 1.1.0.90 Sensor Hub coefficients, not a listening test. The [expansion branch](sensor-rate-expansion.md) repeats each sample group and then filters it. The [reduction branch](sensor-decimator-math.md) filters first and keeps every F-th group. Both use the same coefficient family, but repetition contributes a separate frequency response on expansion only.

## Exact coefficient inputs and frequency axis

The [resampler constructor](sensor0-numeric-math.md) supplies four type-1 presets. At `0x0054ab12` the initializer reads the active-section count; it tests the row's low type byte at `0x0054ac3c` and reads the five stored binary32 values at `0x0054abdc/0x0054abe0`. It copies the numerators as stored and negates the two feedback coefficients at `0x0054ac06..0x0054ac32` before the runtime adds those feedback terms. Each preset has zero header gain inputs. With the shared initializer's zero-gain conversion the separate pre-cascade multiplier is 1. The model includes exactly 19 active sections; it does not count the zero-filled slots after the selected rows.

| F | Preset start in unpacked file | Active sections | Constructor rate argument, Hz | Expansion input-rate axis, Hz |
|---:|---|---:|---:|---:|
| 2 | `0x1fb748` | 4 | 16,000 | 8,000 |
| 3 | `0x1fb934` | 5 | 48,000 | 16,000 |
| 4 | `0x1fbb20` | 5 | 48,000 | 12,000 |
| 6 | `0x1fbd0c` | 5 | 48,000 | 8,000 |

The last two columns define the **reference axes for this expansion calculation**. Divide the chosen expanded rate `Fs` by F for the input rate `Fin`. These raw rows are not redesigned from a frequency argument in the initializer; their transfer depends on normalized frequency. The constructor rate is not evidence of a negotiated rate, and need not equal the actual clock of the samples entering a reduction branch.

For one ideal lane let `u=exp(-j·2πf/Fs)`. The ideal section response uses the exact stored signed coefficients, before runtime rounding. Its denominator keeps the signs of the original stored `a1,a2`:

```text
Hsection(f) = (b0 + b1·u + b2·u²) / (1 + a1·u + a2·u²)
Hcascade(f) = product of Hsection(f)
R(F,f)      = (1 + u + ... + u^(F-1)) / F
Hexpand(f)  = R(F,f) · Hcascade(f)
level(f)    = 20·log10(abs(Hexpand(f)))
```

The mathematical separation into zero-stuffing and an F-sample rectangular hold is a way to analyze repetition, not a claim that the firmware writes intermediate zero PCM. Repeating a constant preserves its amplitude before the cascade, so the normalized hold has `R(F,0)=1`. Its first null is at `Fin`, not at every possible image frequency.

## A representative tone and its lower image

Use a steady input sine at `f0=Fin/4`. Its first lower expansion image is at `fi=Fin−f0`. The table gives absolute magnitudes in dB relative to the input sine amplitude, except the last column of the second table, which is the combined image relative to the combined output tone. The values come from using the stored binary32 coefficients as exact numbers in an ideal, unquantized linear recurrence.

| F | Tone f0, Hz | Hold at f0, dB | Cascade at f0, dB | Combined at f0, dB |
|---:|---:|---:|---:|---:|
| 2 | 2,000 | −0.688 | −0.008 | −0.695 |
| 3 | 4,000 | −0.813 | +0.006 | −0.807 |
| 4 | 3,000 | −0.856 | +0.005 | −0.851 |
| 6 | 2,000 | −0.887 | +0.008 | −0.880 |

| F | Lower image fi, Hz | Hold at fi, dB | Cascade at fi, dB | Combined at fi, dB | Image relative to output tone, dB |
|---:|---:|---:|---:|---:|---:|
| 2 | 6,000 | −8.343 | −60.635 | −68.978 | −68.283 |
| 3 | 12,000 | −9.542 | −70.049 | −79.592 | −78.785 |
| 4 | 9,000 | −9.946 | −79.842 | −89.788 | −88.937 |
| 6 | 6,000 | −10.230 | −65.549 | −75.780 | −74.900 |

In these examples the hold explains most attenuation of the output tone, while the cascade explains most lower-image rejection. The small deviation of the cascade’s DC gain from unity is retained in the calculation: −0.00805, −0.00598, −0.00518 and −0.00814 dB for F 2, 3, 4 and 6 respectively. This is a comparison at one normalized test point per preset, not a ranking of maximum images, alias rejection over a band or listening quality.

## Why the reduction example uses another axis

In the width-32 reduction callback, `0x004d2900` calls the filter first, and the copy loop uses the F×lane-count source stride (`0x004d2910..0x004d2946`). There is no expansion hold to multiply into the prefilter response. The separately traced event example uses factor 2 and a 32 kHz **input** axis, not the 16 kHz expansion axis from the table. On that input axis the same cascade yields approximately 0.00, −28.74 and −63.06 dB relative to its own DC at 4, 8 and 10 kHz respectively. The table above should not be substituted for that reduction case.

The [offline checker](../analysis/verify_sensor_resampler_response.py) reads only the known headers and active coefficient rows, checks the constructor and copy/filter witnesses, and re-evaluates the nominal arithmetic without executing firmware. No new file spans or code roots are claimed.
