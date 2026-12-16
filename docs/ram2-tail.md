# Main RAM2 tail: audio tables and buffer callbacks

English | [Русский](ram2-tail.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence index](byte-evidence.md)

Verified islands within unpacked file range `0x015790..0x019b88` of firmware **1.1.0.90**. In the Main RAM2 instruction view, physical file offset `0x00b5a8` corresponds to `0x002b9b20`; in the load view used by the static walker it corresponds to `0x200b9b20`. Add `0x1fe00000` to an instruction-side address to obtain the corresponding load-view address. File intervals are half-open. No target code was executed.

See also: [RAM2 terminal audio structures](ram2-final-audio.md).

See also: [RAM2 local resampling arithmetic](ram2-resample-recurrence.md).

## Six consumed half-window arrays

The selector described in [RAM2 utilities](ram2-utilities.md) returns seven possible table pointers. The checked transform initializer at `0x0c0e4480` actually uses six frame/transform pairs, calls the selector through `0x0c0e45da`, and converts the signed halfwords to float. At `0x0c0e45fe..0x0c0e463a` its loop starts at table index 0 and includes index **N/2** for transform size **N**. The next zero halfword in the file is outside the consumed array and is not included in the annotations.

| N / frame | File span and signed halfwords | Array profile |
|---|---|---|
| 128 / 60 | `0x016bc4..0x016c46`, 65 | Leading zeros through index 8; quarter-sine ramp. |
| 128 / 64 | `0x016530..0x0165b2`, 65 | Quarter-sine ramp without the longer zero lead-in. |
| 256 / 120 | `0x01642c..0x01652e`, 129 | Leading zeros through index 16; ramp then maximum plateau. |
| 256 / 128 | `0x0168bc..0x0169be`, 129 | Monotonic profile with distinct, smaller initial values (0, 8, 32, 72). |
| 512 / 240 | `0x0166b8..0x0168ba`, 257 | Leading zeros through index 32; ramp then maximum plateau. |
| 512 / 256 | `0x0169c0..0x016bc2`, 257 | Monotonic profile with distinct, smaller initial values (0, 1, 7, 17). |

For the four ramp-labelled rows, quantized quarter-sine envelopes reproduce every stored halfword. This is a match to the stored values, not proof of the original source generator. The two remaining curves were checked for length, endpoints and monotonicity, but are not given a formula here. The checked initializer never requests transform 256/frame 160. The [mirrored half-window comparison](ram2-mirrored-half-window-bank.md) identifies 129 words at the seventh pointer (file `0x0165b4`) independently of any Main caller.

## IIR ratio selection and four coefficient records

The rate selector `iir_resample_choose_mode` at `0x0c1b4840` selects a direction by comparing the first two rate arguments. It requires exact integer divisibility and bounds the quotient-minus-two index to **0..4**. The five bytes at `0x016c90..0x016c95`, read at `0x0c1b4870`, are **[0, 1, 2, 8, 3]** for first rate smaller. The five at `0x016c98..0x016c9d`, read at `0x0c1b4876`, are **[4, 5, 6, 8, 7]** for first rate larger. Thus ratio 5 maps to mode 8 in either direction, and a non-integer or out-of-range ratio reaches the same mode-8 fallback. Equal rates take the separate no-resampler diagnostic. These are local selector values, not a radio codec's operating rates.

The four tables below are passed by the XIP resampler factories to the initializer ultimately called at `0x0c1b492a` → `0x0c0e1a20`. The latter reads the 12-byte header, uses the word at offset `+0x08` as a section count, and advances 24 bytes per section at `0x0c0e1b70`. Each checked section has a four-byte tag slot with low byte 1 and five finite float words in the coefficient path. This only establishes the consumed prefix of each configuration, not the role of the remaining bytes before the following record.

| Consumed prefix | Factory pointer load | Sections |
|---|---|---:|
| `0x016cbc..0x016d28` | `0x0c1b458a` | 4 |
| `0x016ea8..0x016f2c` | `0x0c1b45ac` | 5 |
| `0x017094..0x017118` | `0x0c1b45d0` | 5 |
| `0x017280..0x017304` | `0x0c1b45f6` | 5 |

## Ordinary CP and PCM entry witnesses

| RAM2 instruction alias | Meaning and incoming evidence |
|---|---|
| `0x002c3d08` | Reads CP-ready byte `0x200de13c`. XIP caller `0x0c10389a` reaches its veneer `0x0c1b53f0`; the odd pointer is also supplied at `0x0c1038c8`. |
| `0x002c3d14` / `0x002c3d6c` | Ordinary A2DP heap allocate-and-clear / release pair. At `0x0c102940..0x0c102946` their odd pointers are handed to list constructor `0x0c0b3b84`. It invokes the allocation callback at `0x0c0b3b90` and stores both callbacks at list offsets `+0x10` and `+0x14`. |
| `0x002c438c` | Audio processing worker called from upper SRAM at `0x0035f24e`; see [PCM routing](codec-pcm.md). Its 24-bit-in-word and signed 16-bit paths both shift samples right by two, and a distinct channel branch in the word path duplicates a sample to two output positions at `0x002c4482..0x002c4486`. These local operations do not establish total gain or negotiated channel format. |

The checker types the associated CP queue/allocator and PCM literal pools individually. The six checked terminal BLs lead to the same non-returning diagnostic already established in [RAM2 utilities](ram2-utilities.md); a generic BL fallthrough would turn some pool words into false Thumb candidates. This is a scoped correction to the candidate walker, not an inference that other diagnostic calls never return.

## Reproduce

The machine-readable `DATA` manifest lists **30 disjoint spans / 2,724 bytes**: six consumed arrays, four IIR prefixes, two byte lookup tables, nine exact diagnostic/name strings, and nine literal pools. The checker also exports four load-view `ROOTS` and the scoped `NORETURN` sites. Remaining bytes are not classified by this pass.

```sh
python3 analysis/verify_ram2_tail.py unpacked.bin
```
