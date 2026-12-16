# Main MCU initialized-data annotations (1.1.0.90)

English | [Русский](init-data-map.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence index](byte-evidence.md)

Within the previously unclassified `0x23e254..0x243a7c` interval, **25 non-overlapping annotations cover 2,185 of 22,568 bytes**. The remaining 20,383 bytes within this interval receive no new classification. These are stored initializer bytes, not a readback after boot. All endpoints are exclusive. Use `file = 0x23e104 + (RAM − 0x200c8180)` for the main initialized data only.

See also: [ANC and audio startup data](init-peripherals.md).

See also: [Local UI and audio initializers](init-ui-audio-defaults.md).

## Hearing and ear-canal processing

| File range | RAM start | Evidence |
| --- | --- | --- |
| `0x23e2c3..0x23e2c5` | `0x200c833f` | Two hearing/scan session bytes start at `0xff`. `0x0c08ab6e` resets the first and conditionally resets the second; `0x0c08aab4` compares the second with the caller's value. |
| `0x23e2c8..0x23e328` | `0x200c8344` | Six 16-byte working records, replaced by a 96-byte copy at `0x0c08afd4..0x0c08afea`. In the image each is **type 1, gain 0, frequency, Q-like field 1**; frequencies are **500, 1000, 2000, 5000, 8000, 8000**. This list is not the generated test-tone list. |
| `0x23e328..0x23e378` | `0x200c83a4` | Five 16-byte compensation records, initially byte-for-byte identical to the flash template copied at `0x0c08ad10..0x0c08ad16`. Later writes adjust the values at record offset +4. |
| `0x23e378..0x23e438` | `0x200c83f4` | Twelve 16-byte ear-scan result records. `0x0c08be12` reads 192 bytes; `0x0c08be50` writes 12-byte input triples into 16-byte slots. Initial records have type 1, gain field −20.0, Q-like field ≈0.707, and frequency values **100, 200, 600, 800, 1000, 2000, 4000, 6000, 8000, 10000, 12000, 14000**. These are initial records, not scan results or allowed output limits. |
| `0x23ec2c..0x23ec30` | `0x200c8ca8` | Cached 32-bit result, initially 1. Read at `0x0c09308e` when the alternate call is skipped. |
| `0x23ec30..0x23ec48` | `0x200c8cac` | Six calibration floats. The load at `0x0c093174` feeds the 24-byte copy at `0x0c093484`. |
| `0x23ec48..0x23ec50` | `0x200c8cc4` | Two 32-bit control values, each initially 255. Both are written at `0x0c0932fc..0x0c0932fe`. |
| `0x23ec50..0x23ec52` | `0x200c8ccc` | 16-bit envelope denominator, initially 1152, set again at `0x0c093616`. The two bytes after this field are not inferred. |
| `0x23ec54..0x23ec60` | `0x200c8cd0` | Three generator fields: amplitude multiplier 1.0, frequency 500, table step 1. The multiplier write is at `0x0c0937bc`; the frequency read at `0x0c09352c`; the step write at `0x0c093428`. |
| `0x23ec60..0x23ed20` | `0x200c8cdc` | Four consecutive 48-byte hearing-compensation lookup tables. `0x0c0938c4`, `0x0c0938da`, `0x0c093970` and `0x0c09399a` load the four bases; each table has twelve floats. |

## Spatial data and small state fields

The two spatial FIR bank bases come from `0x0c0df194..0x0c0df196`. The selector advances by **1,024**, but the copy loops at `0x0c0e0878`, `0x0c0e0896` and `0x0c0e08b4` consume only **256 bytes per selected bank**. The [64 words in each selected slice](upper-ram-spatial-fir-block.md) are reversed in the working array. These six ranges cover the three indices shown in the [spatial audio trace](spatial-audio.md) when the extra index is zero. They do not label the remaining 768 bytes in each stride, and the linked preset selects index 1, not all six slices simultaneously.

| Bank and index | File range | RAM start |
| --- | --- | --- |
| A / 0 | `0x23eef0..0x23eff0` | `0x200c8f6c` |
| A / 1 | `0x23f2f0..0x23f3f0` | `0x200c936c` |
| A / 2 | `0x23f6f0..0x23f7f0` | `0x200c976c` |
| B / 0 | `0x23faf0..0x23fbf0` | `0x200c9b6c` |
| B / 1 | `0x23fef0..0x23fff0` | `0x200c9f6c` |
| B / 2 | `0x2402f0..0x2403f0` | `0x200ca36c` |

| File range | RAM start | Evidence |
| --- | --- | --- |
| `0x23ed2d..0x23ed2e` | `0x200c8da9` | Direct clock-tune gate, initially 1, byte read at `0x0c09ade6`. |
| `0x23eec8..0x23eecc` | `0x200c8f44` | 32-bit EQ lane mask, initially 3. The tests at `0x0c0b2548` examine bits 0 and 1. |
| `0x24231c..0x242320` | `0x200cc398` | Binary32 A2DP latency factor, initially 1.0; `0x0c102394` can restore 1.0 and `0x0c103814` writes a supplied value. |
| `0x243930..0x243931` | `0x200cd9ac` | Wear-processing branch selector, initially 1; byte read at `0x0c10bf38`. |
| `0x243934..0x243938` | `0x200cd9b0` | 32-bit wear-history index, initially 7; used as an indexed word-store slot at `0x0c10bfa4`. This is not a time threshold. |
| `0x24394c..0x243950` | `0x200cd9c8` | Four initial slot bytes `[0, 1, 2, 3]`. `0x0c10bb70` overwrites them with reordered configuration values. See [capacitive sensing](capsensor.md); neither ordering proves physical electrode labels. |
| `0x243950..0x243958` | `0x200cd9cc` | Two floats, initially 1.0 and 1.0, stored by `0x0c10ba20`. No physical calibration units assigned. |
| `0x243960..0x243967` | `0x200cd9dc` | First seven calibration state bytes, all initially 1; byte-wise dispatch at `0x0c10f492`. Does not assert the end of the entire array. |
| `0x2439cc..0x2439d0` | `0x200cda48` | 32-bit sync-tune skip count, initially 50; decrements only while positive at `0x0c127700`. Not a physical time interval. |

Run `python3 analysis/verify_init_data_map.py unpacked.bin`. It checks the fixed sample, span geometry, representative values and code anchors. It reports offsets and lengths, not payload dumps; the firmware does not execute.
