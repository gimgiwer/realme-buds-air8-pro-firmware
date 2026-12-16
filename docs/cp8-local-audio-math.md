# CP slot 8: LHDC v5 final PCM rounding and saturation

English | [Русский](cp8-local-audio-math.ru.md) · [Windowed synthesis](cp8-dsp-code.md) · [Spectral group math](cp8-fixed-point-detail.md) · [Slot-8 data](cp8-data-map.md)

In firmware **1.1.0.90**, the checked slot-8 output path rounds and clips synthesized signed samples into 32-bit PCM work words. The 16- and 24-bit selectors use different limits. These are local digital limits, not a measurement of output hardware or proof of a negotiated mode. Three setup literal spans add **16 bytes** to the map of CP text 8.

See also: [LHDC v5 overlap reconstruction](cp8-overlap-reconstruction.md).

## Output scaling and limits

The setup predicate at `0x002047fa..0x00204800` admits format selectors B=16 and B=24: clearing bit 3 must give 16, in addition to the routine's other setup checks. Instructions `0x00204908..0x0020493e` build these values from B rather than looking them up in a PCM table:

| Value | Decoder offset | Selector 16 | Selector 24 |
| --- | --- | ---: | ---: |
| Shift `31−B` | `+0x9ac` | 15 | 7 |
| Bias `2^(30−B)` | `+0x9b0` | 16,384 | 64 |
| Lowest output | `+0x20` | −32,768 | −8,388,608 |
| Highest output | `+0x1c` | +32,767 | +8,388,607 |

The call at `0x002058d6` runs synthesis in the working buffer. The loop that follows applies `t = (s + bias) >> shift` to each signed 32-bit synthesized word, with a 32-bit add and an **arithmetic** right shift; it then clamps `t` to the stored lower and upper limits. For a sum within the signed word range, this rounds half steps towards positive infinity. In the 16-bit path, for example, `s = +16,384` becomes 1 and `s = −16,384` becomes 0. The four-word body is at `0x00205948..0x002059b6`; the one-to-three-word tail begins at `0x002059c8`. Both store full words. This operation is separate from the [spectral group clamp](cp8-fixed-point-detail.md) and the [LLAC slot-6 output conversion](cp6-synthesis-state.md), which has a different positive limit in its scaled branch.

## Count and initial context fill

The setup uses multiply-high and shifts at `0x00204952..0x00204964` to store the count P from `floor(F × K / 10000)` for the checked positive arithmetic. Here F is the setup rate argument and K is the separate block parameter, except that the 44,100 branch at `0x00204a2c` substitutes 48,000 for this count calculation. For example, F=48,000 and K=50 gives P=240. The value in context `+0x24` is the output word count used by the conversion loop. The synthesis constructor gets `2P` at `0x002049fe`; the leaf at `0x00204a34` uses the existing byte `log2` table for short counts. These numbers describe working lengths, not actual playback rates.

The context initializer obtains work slot 5 at `0x00204812` and clears exactly **788 words (3,152 bytes)** before filling fields. It loads an eight-byte zero via `0x00204822` and stores pairs with `0x00204840`. On a word-aligned base that is also eight-byte aligned, the loop writes 394 pairs. With base bit 2 set, it writes one word before the loop, 393 pairs, and one last word at `0x0020485a`. These are runtime stores, not a zero-filled block in the image.

## Verified file spans

All intervals are half-open offsets in the unpacked image. No new code roots or exclusions are needed: these words were already outside the candidate Thumb walk.

| File interval | Bytes | Confirmed use |
| --- | ---: | --- |
| `[0x03d760,0x03d768)` | 8 | Zero pair used by the context-fill loop |
| `[0x03d768,0x03d76c)` | 4 | Multiply-high constant for division by 10,000 |
| `[0x03d76c,0x03d770)` | 4 | Address of the already-documented byte `log2` lookup |

**Reproduce:** `python3 -B analysis/verify_cp8_local_audio_math.py unpacked.bin` with Capstone 5. Add `--ranges` for the verified annotation TSV. The [checker](../analysis/verify_cp8_local_audio_math.py) verifies the digest, instruction and literal witnesses, and the fill extent without running the firmware.
