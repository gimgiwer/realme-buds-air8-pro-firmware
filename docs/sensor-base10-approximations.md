# Sensor base-10 approximations: gain and environment score

[Русская версия](sensor-base10-approximations.ru.md)

Two shared Sensor Hub helpers in stock 1.1.0.90 turn a base-10 exponent into a binary32 gain word and a positive normal binary32 ratio into a log-like score. They are approximations, not inverse operations. This is a static trace and an offline replay for ordinary finite inputs; it makes no claim about acoustic levels or what runs on a particular unit.

## Exponent helper: construct the result word

The [local EQ initializer](sensor-biquad-nyquist-fallback.md) multiplies the header gain by the stored binary32 value near 0.05 at `0x0054aad6`, calls `0x0054f0a4` at `0x0054aada`, then stores its result at context `+0x14` at `0x0054aae2`. This passes an exponent near dB/20; it does not pass the dB number itself.

Inside the helper, the multiply at `0x0054f0ac` takes the base-10 exponent to a base-2 scale. The sign comparison at `0x0054f0b4` precedes the lower clamp at `0x0054f0b8`. The float truncation `0x0054f0bc` and the conditional addition at `0x0054f0ca` yield the adjusted fraction used by the rational term. A negative scaled value exactly equal to an integer gives adjusted fraction **1**, not 0. The sequence then forms a binary32 number at the word scale, converts it to an unsigned integer at `0x0054f106`, and returns those bits in the float register. The caller treats them as a binary32 gain, not the numeric value of the integer.

Here `R` rounds a separate operation to binary32 with nearest-even for the replay. The named coefficients are the exact stored values in the previously typed pool `[0x1d7fac,0x1d7fcc)`.

| Name | Stored binary32 word | Role |
|---|---|---|
| A | `0x40549a78` | Approximation to log₂(10). |
| K | `0x42f28c51` | Bias used to form the result word. |
| D | `0x409af5f8` | Denominator offset. |
| C | `0x41ddd2fe` | Reciprocal-term numerator. |
| B | `0xbfbebc8d` | Signed slope. |

```text
v = R(z*A)
x = max(v, -126)
r = R(R(x - trunc(x)) + (v < 0 ? 1 : 0))
u = R(C / R(D-r))
l = R(r*B)
p = R(R(R(x+K) + l) + u)
E(z) = binary32_from_word(trunc_u32(R(p*2^23)))
```

As a boundary example, exponent inputs `0xbe9a209b` and `0x3e9a209b` scale to exactly −1 and +1 respectively. The negative case uses r=1 and returns `0x3f0000c0` (0.5000114441); the positive case uses r=0 and returns `0x40000000` (2.0).

## Log helper: use both the raw word and its mantissa

At `0x0054f12c..0x0054f136`, the bit insertion overwrites all nine sign/exponent bits with 126: the new binary32 mantissa value m is in [0.5, 1). The original raw input word is separately converted as an **unsigned integer** to binary32 at `0x0054f146`. The helper combines the scaled word, a signed linear term in m and a reciprocal term. Separate additions and multiplication by the final constant give the return at `0x0054f15e..0x0054f172`; there is no fused addition here.

The constants are in the previously typed pool `[0x1d8018,0x1d8030)`. Its first word is 2⁻²³; the remaining five, in file order, are P, B2, C2, K2 and S below. This model is for positive normal input ratios.

| Name | Stored binary32 word |
|---|---|
| P | `0x3eb444f9` |
| B2 | `0xbfbfbf75` |
| C2 | `0xbfdce9a3` |
| K2 | `0xc2f87377` |
| S | `0x3e9a209b` |

```text
w = unsigned_word_of_binary32(z)
m = binary32_from_word((w & 0x007fffff) | 0x3f000000)
a = R(C2 / R(m+P))
b = R(R(w) * 2^-23)
c = R(m*B2)
L(z) = R(R(R(R(b+K2) + c) + a) * S)
```

For input 1.0, L returns `0xb540a8c2` (about −0.0000007177), not exactly zero. The same replay gives `E(L(1)) = 0x3f800080`, about 1.0000152588, while E(0) itself is exactly 1. This is an ordinary finite example of the two approximations not cancelling.

## EQ and environment examples

These are synthetic EQ header inputs using the existing gain path, not claims that the stock header takes each value. The previously documented mode-4 header uses the zero row of this calculation. The last column runs the resulting binary32 gain through L and multiplies by 20; the EQ initializer does not perform that round trip.

| Header dB | Replayed gain | Gain word | Diagnostic-style 20×L(gain), dB |
|---:|---:|---|---:|
| −13 | 0.2238626480 | `0x3e653c40` | −13.001218796 |
| −6 | 0.5011825562 | `0x3f004d80` | −6.000140190 |
| 0 | 1.0000000000 | `0x3f800000` | −0.000014354 |
| +6 | 1.9952774048 | `0x3fff6540` | +6.000005722 |

The [environment worker](sensor-event-state-labels.md) takes a different input: powers are multiplied by 2⁻⁴⁶, summed, square-rooted and divided by the [event window denominator](sensor-event-window-power.md) before the call at `0x004c85b4`. Its multiply at `0x004c85c4` applies 20 to the returned log-like score. For a synthetic sum with one selected power equal to 2⁴⁶ and the other selected powers zero, the numerator after scale and square root is 1. Using the traced denominator `0x42af453b`, the ratio rounds to `0x3c3af4f1`. The resulting local score is `0xc21b6a0d`, about −38.8535652. This only tests the shown arithmetic; it is not an environment label decision or a calibrated sound-pressure reading.

The [offline checker](../analysis/verify_sensor_base10_approximations.py) verifies the known literal pools, scoped instructions and every rounding step in these finite cases using exact rational arithmetic to select the binary32 results. No code roots or newly typed byte spans are claimed.
