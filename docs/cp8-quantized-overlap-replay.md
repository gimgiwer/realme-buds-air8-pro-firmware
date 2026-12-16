# CP8: quantizing the overlap output without quantizing history

English | [Русский](cp8-quantized-overlap-replay.ru.md) · [Two-block overlap replay](cp8-imdct-overlap.md) · [Stock local conversion](cp8-local-audio-math.md)

Stock **1.1.0.90** CP8 retains a raw overlap slice for the next block. The quantizer runs on the completed current output, not on that slice. This joins the earlier two-block transform/overlap replay with the exact local 16- and 24-bit selector arithmetic. The destination still contains full signed **32-bit words**. The report stops there, before any external PCM packing, format negotiation or device behavior.

See also: [LHDC v5: output representation and lane order](cp8-pcm-output-layout.md).

## Exact handoff between the two loops

The outer worker saves its destination argument r3 at stack +`0x30` (`0x00204a86`), and puts the scratch pointer from context +`0x998` at stack +`0x34` (`0x00204b2c..0x00204b32`). At `0x002058c6..0x002058d6` it calls synthesis with third argument 1 and passes the latter pointer as its second argument. Synthesis saves that output argument at `0x002073c2`; it separately obtains history through its own state +`0x24` (`0x002073b4..0x002073bc`). The retained history comes from T[L+P:L+P+W] and is not the quantizer input.

On return the caller reads the raw words through stack +`0x34` and writes through stack +`0x30` (`0x002058f2..0x00205902`). The conversion uses the P count from context +`0x24`, and that same word is the ordinary return count. The three replay sizes P=240, 480 and 960 use complete quartets; the code also has an already checked scalar tail at `0x002059c8`. No change to the raw history is part of this quantization.

## Signed conversion and ties

The bias and shift are loaded at `0x002058ce..0x002058d2`; the lower and upper limits are loaded after synthesis. Using the existing [selector setup](cp8-local-audio-math.md), the word-level rule is:

```text
shift = 31 - B
bias = 1 << (shift - 1)
t = s32(raw_word + bias) arithmetic_shift_right shift
out = clamp(t, -(1 << (B-1)), (1 << (B-1))-1)
```

| B | Shift | Bias | Output limits |
| ---: | ---: | ---: | --- |
| 16 | 15 | 16,384 | [−32,768, 32,767] |
| 24 | 7 | 64 | [−8,388,608, 8,388,607] |

For sums that fit a signed 32-bit word, ties go toward positive infinity, not to an even integer or away from zero. The four raw values −bias−1, −bias, bias−1 and bias produce −1, 0, 0 and 1 in either selector. The isolated examples ±(2^30+2^16) are clipped to the corresponding signed limits. An independent integer quotient/remainder calculation checks every converted word in the block replay.

## Same two blocks, converted once

The replay reuses the [previous synthetic inputs and generated windows](cp8-imdct-overlap.md). One direct reference takes an ideal inverse transform, applies the real window with its own unquantized history, and independently rounds the resulting values to the same selector limits. The negative control instead wrongly quantizes block A's **retained history** before using it in block B; the current transform and all other calculations are unchanged.

| P | B | First words of A / B | Peak difference to ideal rounded A / B | B words changed by early history conversion | Peak change from early history conversion |
| ---: | ---: | --- | --- | --- | ---: |
| 240 | 16 | 0 / 15 | 0 / 1 | 93 of 96 | 127 |
| 240 | 24 | 3 / 3,756 | 2 / 4 | 95 of 96 | 32,399 |
| 480 | 16 | 0 / 7 | 1 / 1 | 184 of 192 | 128 |
| 480 | 24 | 1 / 1,877 | 3 / 7 | 191 of 192 | 32,495 |
| 960 | 16 | 0 / 4 | 1 / 1 | 365 of 384 | 128 |
| 960 | 24 | 0 / 939 | 6 / 15 | 382 of 384 | 32,505 |

Only the first W positions can differ in that control; the P−W suffix stays identical, and the next retained slice is again raw T. The results are differences between synthetic digital words, not audible error, a universal bound or evidence about actual playback format.

The [checker](../analysis/verify_cp8_quantized_overlap_replay.py) pins the stock image, ordinary pointer and conversion instructions, and six signed-word fingerprints. It reuses already documented synthesis, window and quantizer evidence; no new byte annotations or walker roots are added.

```sh
python3 -B analysis/verify_cp8_quantized_overlap_replay.py unpacked.bin
```
