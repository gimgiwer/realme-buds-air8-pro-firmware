# Main XIP: high-rate input decimation before spatial FIR

English | [Русский](xip-spatial-high-rate-decimation.ru.md) · [Local spatial FIR](upper-ram-spatial-fir-block.md) · [Later expansion and blend](xip-spatial-transition-control.md) · [Spatial overview](spatial-audio.md)

Before the local spatial FIR in stock **1.1.0.90**, a high-rate input path filters both sample positions in each lane but keeps just the **second** filtered value of each pair. The two lanes carry independent floating-point histories; the local signed16 staging is a separate conversion. This traces a configured input branch and finite host examples, not the sample rate negotiated during playback, selected app mode, or measured hardware.

## Full blocks and short remainders

For the ordinary processing path, the full-block branch at `0x0c0df8ca..0x0c0df8d0` enters this preparation when the configured rate is **greater than 48,000**. The positive remainder branch independently takes the same rate test at `0x0c0dfd5a..0x0c0dfd68`. They share the history pointer at context +`0xc8` and the staging pointer at +`0xdc`. The first path repeats for **128 output pairs** (`0x0c0df9a2..0x0c0df9b2`); the remainder takes the separate positive count, in output pairs, from +`0xd8` (`0x0c0e01ea`, `0x0c0e0290..0x0c0e029e`). The numbers count local groups, not a duration.

Each inner iteration reads four consecutive **signed32** input words, in local order (A0,B0,A1,B1). The address moves forward 16 bytes. The two lane filters read and write four separate binary32 history words apiece, ordered newest x, previous x, newest y, previous y. The full path saves them at `0x0c0df9b4..0x0c0df9d0`, and the remainder at `0x0c0e02a0..0x0c0e02bc`. These are unquantized input and filter words, not values recovered from the signed16 staging.

## Rounding and the retained phase

The full block loads the four constants at `0x0c0df7f0..0x0c0df7fc`; the positive remainder loads a bit-identical set at `0x0c0e01b4..0x0c0e01c0`. In order a,b,c,d, the words are `0x3e2fb0cd`, `0x3e95f61a`, `0x3f15f61a`, `0xa5800000`. The last is negative and nonzero. These match the [later expansion](xip-spatial-transition-control.md) pool at `0x0c6fd4` word for word, but the decimator does not duplicate samples and the two operations are not inverses.

In one lane, x1/y1 name the newest stored input/output, x2/y2 the previous pair of histories. Convert the two new signed words p and q separately to binary32. The even calculation starts with a separately rounded negative product, then accumulates the new-input term last. The odd calculation uses `FMA(b,q,...)` **before** the term from p and the feedback from the just-computed even output. Thus substituting a single generic recurrence with the even order for both changes floating-point words.

```text
# RN is binary32 rounding; FMA is one fused binary32 operation.
p, q = RN(input_even), RN(input_odd)
e = FMA(b, p, FMA(-d, y1, FMA(c, x1, FMA(b, x2, RN(-a*y2)))))
o = FMA(-d, e, FMA(c, p, FMA(b, q, FMA(b, x1, RN(-a*y1)))))

stage_s16 = low_signed16(trunc_s32(o) ASR 8)
x1, x2, y1, y2 = q, p, o, e
```

The `VCVT` → signed right shift → halfword store sequence at `0x0c0df958..0x0c0df966` and `0x0c0df996..0x0c0df9b0` writes the odd result of A and then B. The mirror sequence at `0x0c0e0246..0x0c0e029c` does the same for the remainder. For the finite signed32-range inputs considered here, conversion to signed32 truncates toward zero, then the **arithmetic** shift by 8 precedes the low-halfword store. There is no separate signed16 saturation step. Finally the two halves are loaded **with sign extension** and converted to binary32 into the respective arrays at +`0xa8` and +`0xac`, at `0x0c0df9e2..0x0c0dfa10` or `0x0c0e02d2..0x0c0e0302`. This is a local staging step before FIR, not a codec output format.

## Ordinary synthetic blocks

The zero-history fixture supplies 262 signed words per lane. A[i] is `((1103*i+37) mod 2030871)-750000`, B[i] is `((58943*i+101) mod 1909651)-950000`. It processes 128 output pairs and then a three-pair remainder with both histories carried forward. The staged words illustrate the different phase and state behavior:

| Part | Staged A/B pairs |
| --- | --- |
| Full block, first two | (−2573,−3193), (−2981,−3260) |
| Remainder, all three | (−1826,3082), (−1817,3543), (−1809,−2551) |

Keeping the even result instead changes all 256 staged words of the full block and all six words of the remainder. Clearing history before the remainder changes all six remainder words. Using the even arithmetic order for the odd calculation changes 92 and 1 floating-point pairs across both lanes in the full block and remainder, respectively, but not the signed16 words for this fixture. The checker fingerprints the actual pair staging and all eight final float history words independently of the reported examples.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x0c7b74,0x0c7b84)` | Four binary32 constants read by the full-block decimator. |
| `[0x0c83d0,0x0c83e0)` | Identical four-word pool read by the positive remainder. |

The [checker](../analysis/verify_xip_spatial_high_rate_decimation.py) pins the stock image, symbolically verifies the two lanes and both floating-point histories, and checks both host blocks. This classifies 32 literal bytes, adds no instruction roots, and does not run firmware on a device.

```sh
python3 -B analysis/verify_xip_spatial_high_rate_decimation.py unpacked.bin
```
