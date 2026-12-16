# Sensor biquads: peak and the two shelf forms

English | [Русский](sensor-biquad-peak-and-shelves.ru.md) · [Preset layout and gain](sensor-biquad-design.md) · [Band-pass, notch and all-pass](sensor-biquad-band-notch-allpass.md) · [Sensor exponential approximation](sensor-base10-approximations.md)

The local Sensor coefficient builder in stock **1.1.0.90** has three gain-dependent forms: type 8 is a peak, type 9 a low shelf and type 10 a high shelf. These are **Sensor** type numbers, distinct from the main-core [hearing compensation shelf](hearing-compensation-shelf-coefficients.md) selectors. The fixture below does not assert that a stock preset selects these forms, or that a user control reaches them.

## Shared positive gain factor

The bounded design table at `0x0054b3d2` leads to `0x0054b6ac`, `0x0054b788` and `0x0054b8a4`. Each forms the same binary32 angle from integer frequency and sample rate and computes local sine S and cosine C. It also scales the input gain g by `0x3daa152d`, approximately log₂(10)/40, then uses a local base-2 bit construction. It clamps the scaled argument below at −126, builds a fractional term using truncation toward zero and adds 1 on the original negative path. The equivalent [base-10 approximation](sensor-base10-approximations.md) uses the same construction but a different leading scale.

The three conversions at `0x0054b73a`, `0x0054b81a` and `0x0054b936` produce an **unsigned integer word** after multiplication by 2²³. Later floating-point operations use the bits as binary32 A, not the numerical integer. The ideal interpretation is A≈10^(g/40); therefore A² is the approximate design amplitude multiplier, not an observed dB setting.

## Peak numerator versus shelf numerator

For type 8, `alpha = R(S/R(Q+Q))`, where R is one binary32 rounding. At `0x0054b742..0x0054b772` the two distinct terms are `R(alpha*A)` and `R(alpha/A)`. Before division by the separately rounded denominator `1 + alpha/A`, the design row uses:

```text
a1,a2     = -2*C, 1-alpha/A
b0,b1,b2  = 1+alpha*A, -2*C, 1-alpha*A
```

For the shelves, first form independently rounded sums P=A+1 and M=A−1, products PC and MC, and then `Bplus=P+MC`, `Bminus=P-MC`, `Tplus=M+PC`, `Tminus=M-PC`. The two instruction blocks `0x0054b82e..0x0054b88e` and `0x0054b94a..0x0054b9aa` use the following unnormalized coefficient forms:

| Type | Denominator, a0 / a1 / a2 | Numerator, b0 / b1 / b2 |
|---|---|---|
| 9, low shelf | `Bplus+beta, -2*Tplus, Bplus-beta` | `A*(Bminus+beta), A*(2*Tminus), A*(Bminus-beta)` |
| 10, high shelf | `Bminus+beta, 2*Tminus, Bminus-beta` | `A*(Bplus+beta), (-2*A)*Tplus, A*(Bplus-beta)` |

Each coefficient is then divided separately by a0 and returned in design order `[a1,a2,b0,b1,b2]`. The denominator feedback signs are reversed by the [existing initializer](sensor-biquad-design.md), not by these design equations. Here beta is **not** evaluated as `2*sqrt(A)*alpha`: the firmware rounds the square root, doubles it, multiplies by S and only then divides by the independently rounded 2Q. The low and high middle numerator terms also use the operation orders shown, with the factor −2 already combined with A on the high route.

## Finite fixture: distinguish the one-ULP shelf alternative

Use the same [small-angle path](sensor-biquad-band-notch-allpass.md) as before, with synthetic frequency 4,000 and sample rate 48,000. For this fixture take Q from the binary32 word `0x3f34fdf4` (about 0.707). It is only a chosen input to these three branches. The sine and cosine words are `0x3f000000` and `0x3f5db3d8`. At g=−6, 0 and +6, the output A words are respectively `0x3f353c40`, `0x3f800000`, and `0x3fb4ce40`. At +6 the firmware's beta order yields `0x3f572cc5`; first computing alpha and then multiplying by twice the rounded square root gives `0x3f572cc6` instead.

| Type, g=+6 | a1 | a2 | b0 | b1 | b2 |
|---|---|---|---|---|---|
| 8 | `0xbfb15092` | `0x3f197da7` | `0x3f9981a1` | `0xbfb15092` | `0x3eccf4c9` |
| 9 | `0xbfb166a2` | `0x3f08cd0a` | `0x3f91056d` | `0xbfa7f22a` | `0x3ef3563e` |
| 10 | `0xbf943bec` | `0x3ed6c6be` | `0x3fe16b8a` | `0xc01c35b9` | `0x3f70eb5a` |

Under ideal trig and an exact gain factor, the magnitudes at DC / center / Nyquist are `[1,A²,1]`, `[A²,A,1]`, and `[1,A,A²]` for types 8, 9 and 10 respectively. With the rounded words in the +6 fixture, the peak's center is about 1.99528 and each shelf's center is about 1.41254. A −6 fixture cuts the corresponding bands instead. At g=0 the three finite example rows have numerator exactly equal to the normalized denominator, so their **coefficient transfer functions** are unity. This is not a proof of bit-identical PCM through the recursive implementation, nor an acoustic measurement.

## Checked file span

The half-open range `[0x1d4894,0x1d4898)` adds **4 bytes**: binary32 `0x4b000000` (2²³), read at `0x0054b72e`, `0x0054b80a` and `0x0054b926` before the unsigned conversion. The earlier eight words ending at this range were already typed. No code roots are added.

The [offline checker](../analysis/verify_sensor_biquad_peak_and_shelves.py) pins the direct branches and literal operands, tests all nine finite coefficient rows and checks ideal responses. It does not execute firmware.
