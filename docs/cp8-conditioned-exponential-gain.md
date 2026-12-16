# CP8: conditioning the input to the approximate exponential gain

English | [Русский](cp8-conditioned-exponential-gain.ru.md) · [Earlier group and exponential summary](cp8-fixed-point-detail.md) · [Separate spectral fill](cp8-spectral-zero-run-fill.md)

Stock **1.1.0.90** CP8 has an ordinary local call sequence that first conditions a scalar, then converts it to a gain with an approximate base-two exponential. The conditioning uses two different formulas around 504 and a limit of 30 on just one branch. The analysis here follows those local scalar arguments and stores; it does not assign physical units or identify the origin of the upstream values.

## Local conditioner: one fused step, then a limit on the upper branch

The call `0x00205be6` goes to `0x00208d5c` with the signed integers a, b and the binary32 scalar c. At `0x00208d5c..0x00208d60` the signed comparison puts equality with 504 on the upper branch. `s32` below means the signed interpretation of the low word of an integer subtraction. `RN32` rounds one step to binary32, and `FMA32` rounds a multiply-add just once.

```text
if a < 504:
    x = FMA32(RN32(s32(a-b)), c, RN32(b))
else:
    p = FMA32(RN32(s32(504-b)), c, RN32(b))
    x = RN32(RN32(s32(a-504)) + p)
    x = 30 if x > 30 else x
```

The lower branch is `0x00208d9c..0x00208db6`. On the upper branch the addition at `0x00208d8a` follows the single fused operation `0x00208d82`; the compare-and-select at `0x00208d8e..0x00208d96` limits that sum, not either term. With synthetic b=40 and c=0, a=503 gives 40 but a=504 gives 30, so applying the limit to both branches would change the helper.

## Exact arithmetic of the exponential approximation

The next call at `0x00205bea` passes x directly to `0x00209098`. The existing pool `[0x041e18,0x041e3c)` supplies the stored words. The early branch compares with −126 at `0x002090b4..0x002090c8`. For the checked finite inputs, the `VCVT` conversions below truncate toward zero; reinterpretation does not do another floating-point conversion.

```text
if x < -126:
    return from_bits32(0x008000a7)
z = RN32(RN32(x - RN32(trunc_i32(x))) + (1 if x < 0 else 0))
p = RN32(x + A)
q = RN32(B / RN32(C - z))
w = FMA32(-z, D, RN32(q + p))
bits = trunc_u32(RN32(w * 2^23))
return from_bits32(bits)
```

| Term | Stored word |
| --- | --- |
| A | `0x42f28c51` |
| B | `0x41ddd2fe` |
| C | `0x409af5f8` |
| D | `0x3fbebc8d` |

The negative-integer case has z=1, not zero. The final subtract at `0x002090fe` is fused; `0x00209106..0x0020910a` numerically converts to an unsigned integer, then returns its **bits** as binary32. The caller stores the unscaled gain at `0x002051e8`, then passes that gain through a **separate** multiply by 2,048 at `0x002051f0`. The existing `[0x03e0a4,0x03e0a8)` literal is that scale, not a second exponent coefficient.

## Host checks and meaningful distinctions

| Synthetic a with b=0, c=0.01 | Conditioned x word | Returned gain word |
| ---: | --- | --- |
| 503 | `0x40a0f5c2` | `0x4202af80` |
| 504 | `0x40a147ae` | `0x42039880` |
| 529 | `0x41f00000` | `0x4e7fff80` |

At x=−126, the formula coincidentally returns `0x008000a7`, the same word as the strictly-below early branch. One binary32 step above −126 gives `0x0080001d` along the formula path. This relationship does not make the threshold inclusive. On a different finite input, x=−0.09375 returns `0x3f6fe2c0`; prematurely rounding the final subtracted product instead gives `0x3f6fe280`.

On the **9,985** synthetic x values spaced 1/64 apart from −126 through 30 inclusive, the checked reconstruction's maximum relative difference from `2^x` is **0.0000639434**, at x=29.171875. That is a result for this grid, not a bound for all inputs or a device measurement.

The [checker](../analysis/verify_cp8_conditioned_exponential_gain.py) pins the stock image and 64 instruction witnesses spanning 240 existing candidate bytes. Both literal ranges were already typed. No new data annotations or walker roots are added.

```sh
python3 -B analysis/verify_cp8_conditioned_exponential_gain.py unpacked.bin
```
