# Sensor biquads: preset type, coefficient layout and gain

English | [Русский](sensor-biquad-design.ru.md) · [Bounded design dispatch](sensor0-code.md#bounded-thumb-dispatch-tables) · [Transfer-function presets](sensor5-data.md) · [Runtime recurrence](sensor-decimator-math.md)

The sensor low-pass and high-pass branches are reachable through a preset initializer, not just entries in a compile-time jump table. The ordinary initializer preserves the preset's type when the input frequency is below half the sample rate. It then installs the two feedback coefficients with their signs reversed because the runtime recurrence adds its stored feedback terms.

The shared initializer uses [type 0 as a generated fallback](sensor-biquad-nyquist-fallback.md) and type 1 for raw coefficients. The generated filter families are 2/3 (low-pass and high-pass, below), [4/5/6/7 (two band-pass forms, notch and all-pass)](sensor-biquad-band-notch-allpass.md) and [8/9/10 (peak and low/high shelves)](sensor-biquad-peak-and-shelves.md). The traced resampler preset uses type 1 and the 32 kHz transfer-function preset uses 2/3. Compiled alternatives are not evidence of stock selection.

## Which type reaches the design

The shared initializer `0x0054aaac` reads each preset row's low type byte at `0x0054ac3c`. Type 1 takes the already traced raw-coefficient route at `0x0054abd8`. For a generated section, `0x0054ac44..0x0054ac72` tests twice the supplied binary32 frequency against the sample rate and converts the below-half-rate value to an integer frequency. The branch at `0x0054ac74` goes **directly** to the call at `0x0054acba`: type stays in r3 because this edge skips `movs r3, #0` at `0x0054acb8`. The latter instruction belongs to a different edge and was previously mistaken for an unconditional choice at the call.

The known 32 kHz transfer-function preset copied at `0x004c16c6` has six types **2, 2, 3, 3, 3, 3** at frequencies **4,000, 4,000, 200, 200, 100, 100 Hz**. The call at `0x004c16d2` passes the copied preset to `0x00557500`, which passes it onward at `0x00557560` to the shared initializer. All six frequencies lie below half the sample rate, so those rows use the preserved-type path. This contrasts with the type-1 [decimation presets](sensor0-numeric-math.md#exact-filter-preset-fields), whose stored terms are already coefficients. These internal rows are not app labels.

## From design to runtime row

The design worker `0x0054b3bc` uses type−2 for the bounded table at `0x0054b3d2`. Type 2 lands at `0x0054b3e8` and type 3 at `0x0054b474`. Both form the angle using the binary32 approximation to 2π, obtain a sine-like and cosine-like value, and normalize by `1 + sin_like(angle)/(2Q)`. Types 2 and 3 use, respectively, the low-pass and high-pass feed-forward expressions below. The sketch describes nominal finite arithmetic at positive sample rate and nonzero Q.

```c
float theta = (2.0f * pi * frequency) / sample_rate;
float c = cos_like(theta);
float alpha = sin_like(theta) / (2.0f * Q);
float d = 1.0f + alpha;
float v = type == 2 ? 1.0f - c : 1.0f + c;
float a1 = (-2.0f * c) / d, a2 = (1.0f - alpha) / d;
float b0 = (0.5f * v) / d, b1 = (type == 2 ? v : -v) / d;
store_design(a1, a2, b0, b1, b0);
store_runtime(b0, b1, b0, -a1, -a2);
```

The design returns `[a1,a2,b0,b1,b2]`, with the last denominator coefficient stored at `0x0054b9c0`. The shared initializer copies the three numerator words and negates a1 and a2 at `0x0054ac00..0x0054ac32`, and clears four state words per stage. The runtime adds the stored feedback values to the three feed-forward products. Its state write at `0x0054154e..0x0054155a` and its 16-/20-byte state/coefficient advances are separate from the design table.

At an illustrative 32 kHz sample rate, a 4 kHz frequency and Q=0.707, the ideal unit-gain formulas give magnitude **0.707 at 4 kHz** for either type. Type 2 has unity at DC and a zero at Nyquist; type 3 has the opposite endpoints. This is a calculation with ideal sine and cosine, not a precision claim about the firmware's approximation or a device measurement.

## The second consumer applies gain differently

A separate constructor `0x004c697c` passes the type and frequency to the same worker at `0x004c6a08`. It also clears four state words per section and installs the numerator first and negated denominator last. The local code at `0x004c6a88..0x004c6b2c` then multiplies only the **first row's three numerator coefficients** by three successive gain factors. It derives the factors through `0x0054f0a4` from the saved gain field × 0.05, a second initialized-zero field × 0.05, and a literal zero. It does not scale the feedback terms or repeat the gain on every section. The common initializer instead retains a separate pre-cascade gain at +0x14, applied by the float wrapper `0x0054b0ec`.

## Raw-coefficient diagnostic

The type-1 path calls `0x0054b200`, which preserves all five supplied binary32 words in design order. Its diagnostic prints the denominator pair and numerator triple separately. For a finite coefficient the printed integer part is truncated toward zero; it multiplies the absolute fractional remainder by the literal 1,000,000 at `0x0054b320` and truncates again. A separate minus sign is used only when the coefficient is negative and its integer part is zero. For example, −0.125 gets the prefix “-”, integer 0 and digits 125000; −1.125 uses the signed integer −1 instead. The print conversion does not quantize the coefficient row.

## Data spans

| Half-open unpacked range | Direct use |
| --- | --- |
| `[0x1d424c, 0x1d4250)` | Binary32 million for the fractional display. |
| `[0x1d4250, 0x1d425c)` | NUL-terminated `iirfilt_raw`, addressed at `0x0054b372`. |
| `[0x1e655c, 0x1e659e)` | Five-term coefficient format, addressed at `0x0054b34c/0x0054b378`. |
| `[0x1e659e, 0x1e65a0)` | NUL-terminated minus prefix, addressed at `0x0054b222/0x0054b22c`. |

These ranges add **84 typed bytes**. The previously mapped TBH, 2π word and preset data are not counted again. Verify with `python3 -B analysis/verify_sensor_biquad_design.py unpacked.bin` (Capstone 5). It only reads the pinned image and checks ideal examples, without executing firmware.
