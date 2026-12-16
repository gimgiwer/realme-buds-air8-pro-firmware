# Sensor DSP: resampling dispatch and local numeric literals

[Русский](sensor0-numeric-math.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence](byte-evidence.md)

Static analysis of unpacked firmware **1.1.0.90**. Most evidence is in sensor segment 0; four exactly referenced filter presets are in segment 5. All file ranges are half-open, and instruction addresses are even Thumb execution addresses. This pass adds **877 typed data bytes in 33 disjoint spans** (430 in segment 0 and 447 in segment 5) and refines the instruction walk without adding speculative roots.

See also: [Base-10 approximations for gain and noise levels](sensor-base10-approximations.md).

## Resampler selector and constructor

The ratio helper `0x00557780` divides the greater positive rate by the lesser, checks that the remainder is zero (`0x00557786..0x0055778e` and `0x005577a6..0x005577ae`), and indexes a byte table with `ratio − 2` only if that unsigned index is below 5. The indexed loads at `0x0055779e` and `0x005577c2` use the following exact table bytes:

| Unpacked range | Direction requested | Modes for integer factors 2, 3, 4, 5, 6 |
| --- | --- | --- |
| `[0x1e06a8, 0x1e06ad)` | Input below output | 0, 1, 2, 8, 3 |
| `[0x1e06b0, 0x1e06b5)` | Input above output | 4, 5, 6, 8, 7 |

Mode 8 is the unsupported selection. In particular, an exact factor of 5 does not select a working constructor. The [event initializer](sensor-wind-event.md) skips this helper when input and output rates are equal; otherwise its previously traced 32,000 → 16,000 call selects mode 4.

The constructor `0x005575ac` compares the original unsigned mode with **7** before the `TBB` at `0x005575e8` (`0x005575d6/0x005575e2`); values above 7 reach diagnostic stop `0x00557730`. The table `[0x1e048c, 0x1e0494)` holds unsigned offsets **[4, 78, 22, 40, 60, 98, 116, 134]**. These paths allocate per-lane filter contexts through `0x0055745c`. If the constructor's frame-length argument is `L`, the branches pass the following length and nominal filter-rate arguments:

| Mode | Branch VA | Factor | Length passed to filter | Nominal filter rate | Preset VA | Stored Thumb processor |
| ---: | --- | ---: | --- | ---: | --- | --- |
| 0 | `0x005575f4` | 2 | 2 × L | 16,000 | `0x202e151c` | `0x004d1ead` |
| 1 | `0x00557688` | 3 | 3 × L | 48,000 | `0x202e1708` | `0x004d1ead` |
| 2 | `0x00557618` | 4 | 4 × L | 48,000 | `0x202e18f4` | `0x004d1ead` |
| 3 | `0x0055763c` | 6 | 6 × L | 48,000 | `0x202e1ae0` | `0x004d1ead` |
| 4 | `0x00557664` | 2 | L | 16,000 | `0x202e151c` | `0x004d27f9` |
| 5 | `0x005576b0` | 3 | L | 48,000 | `0x202e1708` | `0x004d27f9` |
| 6 | `0x005576d4` | 4 | L | 48,000 | `0x202e18f4` | `0x004d27f9` |
| 7 | `0x005576f8` | 6 | L | 48,000 | `0x202e1ae0` | `0x004d27f9` |

The common store at `0x0055771a/0x00557720` writes factor, filter pointer and processor at `+0x10/+0x14/+0x18`. These internal mode codes and nominal filter-rate arguments are not Bluetooth rates or a claim that every route is used. The existing result for mode 4, which keeps every second group after filtering, is unchanged.

## Exact filter preset fields

The filter factory passes the selected preset to `0x0054aaac` at `0x005574f4`. Its initializer reads each 12-byte header as two words plus the section count at `+8` (`0x0054aac6/0x0054aad0/0x0054ab12`); the first two are zero in all four instances. For each of the listed sections, `0x0054ac3c/40` reads and tests only the low **byte** of the type word, which is 1. `0x0054abdc/0x0054abe0` load all five binary32 values starting four bytes after the row's start. The next 24-byte row is selected at `0x0054ac12`, and the count check at `0x0054ac36..0x0054ac3a` bounds those reads.

| Factor | Unpacked header | First row / end of last populated row | Sections | Consumed bytes including header |
| ---: | --- | --- | ---: | ---: |
| 2 | `0x1fb748` | `0x1fb754 / 0x1fb7b4` | 4 | 96 |
| 3 | `0x1fb934` | `0x1fb940 / 0x1fb9b8` | 5 | 117 |
| 4 | `0x1fbb20` | `0x1fbb2c / 0x1fbba4` | 5 | 117 |
| 6 | `0x1fbd0c` | `0x1fbd18 / 0x1fbd90` | 5 | 117 |

The stored row order `w0,w1,w2,w3,w4` becomes a runtime coefficient row `w2,w3,w4,−w0,−w1` (`0x0054ac00..0x0054ac32`). This confirms direct coefficients rather than five frequency specifications or an untyped payload. The remaining three bytes of each type word and unused trailing slots are not included. The totals cover 19 one-byte tags, 95 binary32 values and four 12-byte headers. Example: the first factor-2 row stores approximately `[-0.622142, 0.150962, 0.024729, 0.038534, 0.018228]`.

## Locally referenced math literals

These are literal pools in segment 0, separate from [the larger segment 2 numeric tables](sensor2-dsp-tables.md). Each stored word or binary64 pair below has a checked PC-relative read; alignment bytes outside those accesses are excluded.

| Unpacked range | Local Thumb VA | Covered data |
| --- | --- | --- |
| `[0x1dbac0, 0x1dbb0c)` | `0x00552c20` | Five binary64 terms and nine words for the reducer near `0x005529f8`. Includes split π/2 terms, `2/π ≈ 0.6366197723675814`, upper-word thresholds and two known segment 2 table pointers. |
| `[0x1dbcb8, 0x1dbce4)` | `0x00552e18` | Five binary64 refinements on the other sign path and a high-word comparison literal. |
| `[0x1dc004, 0x1dc04c)` | `0x00553164` | 18 words for the binary32 exponential worker `0x00552fc8`: numeric cutoffs and polynomial constants, split ln(2), and three sign-table pointers. |
| `[0x1dc4e0, 0x1dc534)` | `0x00553640` | Eight binary64 values and five comparison/scale words for the binary64 cosine kernel `0x00553418`, including a term close to 1/24. |
| `[0x1dcba0, 0x1dcbc4)` | `0x00553d00` | Two binary64 literals including the **leading** π/2 part `1.570796251296997`, plus five words including the tail-table pointer. |
| `[0x1dced8, 0x1dcf0c)` | `0x00554038` | Six binary64 values and a threshold word for the binary64 sine kernel `0x00553ee0`, including a term close to 1/6. |
| `[0x1dd828, 0x1dd858)` | `0x00554988` | Four binary64 constants (±10⁻³⁰⁰, ±10³⁰⁰) and four scale/mask words, used by the power-of-two adjustment helper `0x00554890` in the reducer. |

## Instruction walk

Adding the checked resampler branch table reaches **468 new candidate instruction bytes**. Suppressing fallthrough after the two verified terminal diagnostic calls at `0x00557730` and `0x005577cc` removes **124** old candidates, including data mistaken for instructions. Across this baseline that is **+344** net sensor segment 0 candidate bytes, with no change in segment 4 and no added roots. The call targets and typed data describe static evidence, not execution frequency or a whole-function census.

Run `python3 analysis/verify_sensor0_numeric_math.py unpacked.bin` to reproduce the SHA-256, branch, literal and filter checks without executing firmware.
