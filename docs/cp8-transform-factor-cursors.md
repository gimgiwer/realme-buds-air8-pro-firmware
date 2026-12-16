# CP8: transform setup's factor and remaining-length pairs

English | [Русский](cp8-transform-factor-cursors.ru.md) · [Twiddle generator](cp8-generated-twiddles.md) · [Specialized transforms](cp8-joined-transforms.md)

After generating the coefficient pairs, the stock **1.1.0.90** CP8 transform initializer writes a factor list into its working state. For the three checked positive complex lengths this list has four or five two-word entries. The arithmetic below recovers their exact values and distinguishes the list from the ordinary length-based synthesis dispatch.

## The actual square-root bound

The initializer `0x00201680` stores the complex length R at state +0 and the twiddle pointer at +`0x108`. After the table loop it converts R to binary32 and calls `0x00209134` at `0x00201796`. The latter reads the reciprocal-root seed **`0x5f3759df`** at `[0x041e6c,0x041e70)`. For these positive finite inputs, `bits32` and `from_bits32` below reinterpret a word without a magnitude conversion. `RN32` rounds one operation to binary32 and `FMA32` rounds the product plus addend once.

```text
x   = binary32(R)
inv = from_bits32(seed - (bits32(x) >> 1))
v   = RN32(RN32(x * 0.5) * inv)
u   = FMA32(-inv, v, 1.5)
est = RN32(1 / RN32(inv * u))
bound = trunc(RN32(est + 0.5))
```

The fused subtraction is at `0x00209152`, the reciprocal at `0x0020915e`, and the separately rounded addition and truncation at `0x0020179e..0x002017a6`. For R=240 the approximation gives a bound of **16**, whereas the same positive rounding rule after ideal sqrt(240) gives **15**. Both bounds still give the same four records in this fixture. A finite helper-only test at x=66 gives `0x41021f76`; separately rounding the product before the correction would give `0x41021f77`. This test is not a claim about a fourth ordinary transform size.

## Two words per successful division

The output cursor starts at state +8 (`0x002017b0`). The checked branch tries factor 4 using signed `SDIV` and `MLS` for the remainder (`0x00201800..0x00201808`) and keeps trying 4 after a successful division. After failure it can take a factor 2 if the remainder length is even (`0x00201812..0x0020182c`). The test for 3 (`0x00201830..0x00201842`) uses the low word of `n*0xaaaaaaab + 0x2aaaaaaa`, compared unsigned with `0x55555555`. A value strictly below that threshold indicates divisibility by 3 on these positive lengths. The quotient then comes from the signed high half of `n*0x55555556` with a signed adjustment, which is zero for this positive n.

At the subsequent odd-factor step (`0x002018ee..0x002018f8` and `0x002018fa..0x00201906`), the first trial is 5, later trials advance by two, and an odd candidate strictly larger than the bound is replaced by the current remaining length. On the checked sizes a trial of 5 finishes the list; the fallback is not used. All successful writes save `(factor, quotient)` and advance by 8 bytes. The last quotient of 1 is saved before the function returns (`0x00201864..0x00201876`); no extra record is needed on these paths.

| R | Root estimate word | Bound | Records written in order |
| ---: | --- | ---: | --- |
| 120 | `0x412f6af4` | 11 | (4,30), (2,15), (3,5), (5,1) |
| 240 | `0x41784d43` | 16 | (4,60), (4,15), (3,5), (5,1) |
| 480 | `0x41af6af4` | 22 | (4,120), (4,30), (2,15), (3,5), (5,1) |

Thus the writes cover state bytes +8 up to, but not including, +`0x28` for R=120/240 or +`0x30` for R=480. The first words are factors; the second words are successive quotients, not independent transform sizes or bit rates.

## Separate specialized execution

The ordinary transform call `0x00207610 → 0x00203d50 → 0x00201940` loads state +0 at `0x00201944` and selects the 240, 480 or 120 implementation from that length. This dispatch does not read the factor list. The [specialized worker analysis](cp8-joined-transforms.md) separately proves the gather, then radix-5 and its later merge schedule. The factor list here records divisions in the opposite direction; its presence is not evidence that these ordinary workers interpret it as a kernel instruction list.

The [checker](../analysis/verify_cp8_transform_factor_cursors.py) verifies the pinned image and 107 instruction anchors covering 310 already mapped bytes, the existing factor constants and the finite host cases. The integer literals are in the already typed `[0x03a628,0x03a648)` pool. There are no new data annotations or walker roots.

```sh
python3 -B analysis/verify_cp8_transform_factor_cursors.py unpacked.bin
```
