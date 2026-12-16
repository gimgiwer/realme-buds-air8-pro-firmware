# Initialized DAC DC compensation and local ANC controls

English | [Русский](init-local-audio-controls.ru.md) · [Initialized data map](init-data-map.md) · [Sound state](init-sound-state.md) · [Codec HAL labels](xip-codec-hal-labels.md)

Eleven half-open spans identify **65 bytes** of initialized Main data in 1.1.0.90. The mapping is `file = 0x23e104 + (RAM − 0x200c8180)`. These are stored defaults and static consumers, not values read from the earbuds.

| File span | RAM start | Stored data and witnessed use |
| --- | --- | --- |
| `0x23ed30..0x23ed44` | `0x200c8dac` | DAC row A: u32 mask 0, two signed offset words 0, two float32 scales 1.0. |
| `0x23ed49..0x23ed4a` | `0x200c8dc5` | Row A u8 selector 0, read at `0x0c09d03a`. |
| `0x23ed50..0x23ed64` | `0x200c8dcc` | DAC row B: same field layout, mask and offsets 0, both scales approximately 3.652 (`0x4069ba5e`). |
| `0x23ed69..0x23ed6d` | `0x200c8de5` | Row B u8 selector 15 and three packed inputs 4, 4, 15. The four bytes also populate scratch fields at `0x0c09cfe4..0x0c09d008`. |
| `0x23ed72..0x23ed73` | `0x200c8dee` | Scratch descriptor u8 13; read at `0x0c09d098`, shifted by 8 when packed. |
| `0x23ed74..0x23ed76` | `0x200c8df0` | Scratch descriptor u16 `0x0800`; read at `0x0c09d096`, shifted by 16. |
| `0x23ed78..0x23ed7e` | `0x200c8df4` | Scratch descriptor u32 `0x00003000` masked to 21 bits, u8 0 as a conditional bit gate, and u8 0 masked to four bits after packing. Reads are at `0x0c09d0be`, `0x0c09d0c2` and `0x0c09d09a`. |
| `0x23ed7f..0x23ed81` | `0x200c8dfb` | Two u8 inputs 48, 48 at `0x0c09d0e4` and `0x0c09d0e6`, each packed into six bits. |
| `0x23ed82..0x23ed83` | `0x200c8dfe` | Scratch descriptor u8 0 read at `0x0c09d0e8` and shifted by 16. |
| `0x23eea4..0x23eea8` | `0x200c8f20` | u32 local ANC branch mask 3, distinct from the hardware IIR mask and playback EQ lane mask. |
| `0x23eea8..0x23eeac` | `0x200c8f24` | u32 alternate ANC setup divisor 1, distinct from an audio sample rate. |

## DAC DC compensation is conditional

The normal audio path at `0x0c1a49fe` calls `0x0c1a4314`, which uses the getter at `0x0c09cf48`. For each non-null output pointer the getter returns zero if its bit in row A is clear; otherwise it returns the signed offset word as stored. The caller computes the larger magnitude and, when both offsets are zero, stores unity via `0x0c09f358`. For an accepted nonzero magnitude it uses `1 − (max_abs + 1) / 8388607` before passing the signed low halfword of each returned offset to `0x0c09f364`. It does not interpret the mask as a DC offset.

The separate apply loop at `0x0c09d012..0x0c09d092` walks exactly two 32-byte rows. Mask bits 0 and 1 gate their respective offset and scale loads. On a taken branch a selector no greater than 15 indexes a 16-entry table; the selector’s low bit chooses the packed halfword and the scale is converted to signed fixed point with 11 fractional bits. The stored zero masks do not establish that the 3.652 scales are ever applied. After the row loop, the routine packs the scratch fields from `0x0c09d094` onward. Only the exact consumed initializer widths are marked, not every nearby byte or a measured gain.

## ANC branch selection and alternate setup

The local wrapper at `0x0c0f7550` and `0x0c0f755a` routes the same argument to the helpers at `0x0c0b21e0` and `0x0c0b2148`. For nonzero input both inspect mask bits 0 and 1 separately before their respective control operations. For zero input the first helper checks bit 0 at `0x0c0b2226` and rereads bit 0 for the second decision at `0x0c0b222c` or `0x0c0b226a`; that branch is not symmetric. The value 3 does not show two user-selectable ANC modes or prove that ANC is enabled.

A separate runtime byte at `0x200dad84` gates the alternate hardware setup at `0x0c0b1220`. That branch reads the divisor and, for the observed small nonzero values, saves `((2048 / d) + 3) & ~3` with integer division and passes `786432000 / (4 × d)` to the clock helper at `0x0c09ca7c`. Both ANC callers at `0x0c0f84c0` and `0x0c0f8c5a` pass 12 to setter `0x0c0b0e9c`; thus 1 is the image initializer, not an invariant live divisor. Neither computation measures the effective hardware clock or audio latency.

Other bytes in `0x23ed2e..0x23eec8` receive no new classification where an ordinary local consumer or an exact width was not established. Reproduce with `python3 -B analysis/verify_init_local_audio_controls.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_init_local_audio_controls.py) verifies the image hash, initial fields and static instruction anchors without executing firmware.
