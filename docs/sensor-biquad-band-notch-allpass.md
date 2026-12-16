# Sensor biquads: two band-pass forms, notch and all-pass

English | [Русский](sensor-biquad-band-notch-allpass.ru.md) · [Preset layout and gain](sensor-biquad-design.md) · [Nyquist boundary](sensor-biquad-nyquist-fallback.md) · [Runtime recurrence](sensor-decimator-math.md)

The local coefficient builder in stock **1.1.0.90** contains four distinct ordinary forms after its previously traced low- and high-pass branches. Types 4 and 5 are both band-pass, but with different center gain. Type 6 is a notch and type 7 is all-pass in the ideal mathematics. These are compiled forms; this trace does not show that a shipped preset selects any of them.

## Shared denominator, different numerator

The bounded table at `0x0054b3d2` selects type minus two. Its four relevant targets below use the original integer frequency and sample rate and the same binary32 2π literal (`0x40c90fdb`; one stored copy for types 4–6 and another for type 7). The branches convert frequency and sample rate to binary32 before their multiply and divide. They use the common sine-like and cosine-like helpers and compute `alpha = sin_like(theta)/(2*Q)`, `D = 1+alpha`, `a1 = -2*cos_like(theta)/D` and `a2 = (1-alpha)/D`. The real-frequency interpretation below assumes positive Q and a positive center frequency below half the sample rate.

| Type and branch | Returned numerator, b0 / b1 / b2 | Ideal magnitude: DC / center / Nyquist |
|---|---|---|
| 4: `0x0054b4f0` | `sin_like(theta)/(2D), 0, -sin_like(theta)/(2D)` | 0 / Q / 0 |
| 5: `0x0054b56c` | `alpha/D, 0, -alpha/D` | 0 / 1 / 0 |
| 6: `0x0054b5e0` | `1/D, a1, 1/D` | 1 / 0 / 1 |
| 7: `0x0054b648` | `a2, a1, 1` | 1 / 1 / 1 |

The type-4 branch forms the two numerator products with +0.5 and −0.5 at `0x0054b520..0x0054b52c` rather than using alpha as the numerator. The type-5 branch instead negates its already rounded alpha at `0x0054b5a4`. For type 6, `0x0054b634..0x0054b640` stores the same normalized middle value in the numerator and denominator. For type 7, `0x0054b69c..0x0054b6a6` writes exact 1 as the final numerator coefficient and shares the middle term. Reversing the normalized denominator to obtain the numerator explains the unit ideal magnitude of type 7, not a bypass of the sample recurrence.

The common return at `0x0054b9c0` writes a2 at offset 4. The design ordering is `[a1,a2,b0,b1,b2]`; the shared preset initializer at `0x0054ac00..0x0054ac32` installs `[b0,b1,b2,-a1,-a2]` because the stored feedback terms are added by the runtime. Neither coefficient order is inferred from the frequency labels.

## One positive-frequency binary32 replay

Use the synthetic inputs frequency **4,000**, sample rate **48,000**, Q **2**. The angle word is `0x3f060a92`. It selects the small-angle wrapper branches through `0x00552878` for sine and `0x005527f0` for cosine. Each checks against its own stored `0x3f490fd8` threshold and supplies a zero tail. The sine leaf at `0x005547ec` finishes the fused polynomial at `0x00554836..0x0055483a`. In the cosine leaf at `0x0055406c`, this angle takes the compensated path `0x00554114..0x00554138`, with the temporary qx obtained by subtracting `0x01000000` from the angle word and reinterpreting it.

For this fixture, `R` rounds to binary32, `FMA` rounds an entire multiply-add once, and the two `P` terms are the actual fused Horner polynomials over `z`. The wrappers' tail is zero here.

```text
z = R(theta*theta)
s = FMA(R(theta*z), P_s(z), theta)
qx = binary32_from_word(bits(theta) - 0x01000000)
h = FMA(z, 0.5, -qx)
r = FMA(z, R(z*P_c(z)), 0)
c = R(R(1-qx) - R(h-r))
```

The replay gives sine `0x3f000000` and cosine `0x3f5db3d8`. Rounding the mathematical cosine of that angle once instead gives `0x3f5db3d7`, so substituting host mathematical trig would lose precision evidence. The common design denominator row is `0xbfc511a4 / 0x3f471c72`. Separately rounding the branch expressions produces:

| Type | b0 | b1 | b2 | Magnitude at 4 kHz from these rounded words |
|---:|---|---|---|---:|
| 4 | `0x3e638e39` | `0x00000000` | `0xbe638e39` | ≈2.00000013 |
| 5 | `0x3de38e39` | `0x00000000` | `0xbde38e39` | ≈1.00000007 |
| 6 | `0x3f638e39` | `0xbfc511a4` | `0x3f638e39` | ≈0.00000108 |
| 7 | `0x3f471c72` | `0xbfc511a4` | `0x3f800000` | 1 |

These last values evaluate the resulting **coefficient transfer function** in mathematical arithmetic. They are not sample-by-sample binary32 output, measurements, or a bound on cancellation in a physical signal.

## Checked file spans

Two 8-byte wrapper pools are newly typed: cosine bound and zero tail `[0x1db710,0x1db718)`, and sine bound and zero tail `[0x1db79c,0x1db7a4)`. The polynomial arrays and the 2π literals were already typed. This pass adds **16 bytes** and no code roots.

The [offline checker](../analysis/verify_sensor_biquad_band_notch_allpass.py) verifies the exact branch/load evidence, replays the finite binary32 words and distinguishes ideal filter shapes without executing firmware.
