# CP slot 6: LLAC MDCT coefficient reads

English | [Русский](cp6-coefficients.ru.md) · [Other LLAC data](codec-data-map.md)

The [slot-6 decoder](cp-audio.md) in firmware **1.1.0.90** uses two stored coefficient windows in its MDCT synthesis path. This pass proves **3,244 bytes in three disjoint spans**. It follows normal arithmetic and initialization, not packet behavior, and does not reconstruct the coefficients or infer the library's original mathematical formula.

| Unpacked range | Bytes | Confirmed use |
| --- | ---: | --- |
| `[0x058894, 0x0588ac)` | 24 | Six-word selector row at RAM `0x20017c70` |
| `[0x0588c4, 0x058f54)` | 1,680 | 420 stored coefficient words read by the size-240 kernel, base `0x20017ca0` |
| `[0x059044, 0x059648)` | 1,540 | 385 stored coefficient words read by the size-220 kernel, base `0x20018420` |

All file spans are half-open. Slot-6 text uses the `0x00200b80` instruction alias and initialized data uses RAM base `0x20010300`.

See also: [LLAC DSP code boundaries](cp6-dsp-code.md).

See also: [LLAC numeric table consumers](cp6-numeric-tables.md).

## Selecting the coefficient source

- At `0x0020848c..0x0020849e`, the selector computes `rate_class + 6 × r2` and stores a pointer at context +0x48. The preceding `cmp r2, #0; bne` at `0x00208474..0x00208476` takes all nonzero values on another branch before the lookup; hence this evidence establishes **one six-word row**, not two. Its only nonzero word is slot 4, pointing to RAM `0x20017ca0`.
- On the ordinary class/length arithmetic for 48 kHz, the integer operations at `0x00208598..0x002085a8` yield class 4, and `0x00208382..0x00208388` yields 480 before the halving at `0x00208462`. For the 44.1 kHz setup, the branch at `0x002083a0..0x002083b0` uses length 440 before halving, and the branch at `0x002084b8..0x002084bc` overrides the pointer with RAM `0x20018420`. These are static setup paths, not evidence that a phone negotiated either mode.
- The ordinary worker passes the selected pointer from context +0x48 and the length from +0x20 at `0x00200bfc..0x00200c00`. The MDCT synthesis helper `0x002064d0` retains that pointer in `r8` and selects the 220/240 kernels at `0x002064ea..0x002064f2`. The code loads stored words before applying floating-point multiply-add/subtract, for example at `0x00206514..0x00206526` and `0x0020677a..0x0020678c`. This labels the data by its consumer, not by reading the stored words as IEEE floats.

## Exact read bounds, not distances between base pointers

The verifier derives the union of word loads from the loop setup, load offsets, 16-byte stride and stop tests. The offsets in this table are relative to the selected coefficient base. The groups are shown in offset order, not execution order.

| Kernel | Groups covered, byte offsets |
| --- | --- |
| 240 | `[0x000, 0x1e0)`, `[0x1e0, 0x2d0)`, `[0x2d0, 0x3c0)`, `[0x3c0, 0x5a0)`, `[0x5a0, 0x690)` |
| 220 | `[0x000, 0x1c4)`, `[0x1c4, 0x2a0)`, `[0x2a0, 0x378)`, `[0x378, 0x534)`, `[0x534, 0x604)` |

For example, the first size-240 loop starts its coefficient cursor at +0x680 and reads offsets +12, +8, +4 and +0, then moves backwards by 16. The sample cursor runs 15 iterations (0xf0/16), so that group reads +0x5a0 through +0x68c inclusive, not to the start of the next data object. The size-220 loop starting at +0x5f4 runs 13 iterations (0xd0/16). Together with its other four unrolled loops and 13 individual word loads, that kernel reads through +0x600 inclusive.

The adjacent spans `[0x0588ac, 0x0588c4)`, `[0x058f54, 0x059044)` and `[0x059648, 0x059724)` remain unclassified by this pass: neither zero fill nor proximity to an addressed window proves that a byte is used. No new code roots are needed for these data annotations.

**Reproduce:** `python3 analysis/verify_cp6_coefficients.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_cp6_coefficients.py) validates the known image, instruction anchors, selector entries and offset arithmetic without executing the firmware.
