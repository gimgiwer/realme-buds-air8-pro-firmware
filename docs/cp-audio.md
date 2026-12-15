# A2DP audio: from codec selection to the CP frame queue

[Русский](cp-audio.ru.md) · [Image map](firmware-map.md) · [Subsystem notes](firmware-analysis.md)

In **1.1.0.90**, SBC, AAC and both LHDC overlays share a queue manager, but each supplies its own decode callback. The first pointer in the codec's operations table is **initialization**, not the decoder that the coprocessor (CP) calls for each frame. The distinction matters when following indirect calls.

All file offsets below refer to the **unpacked** image. Code addresses use the execution aliases. Clear the Thumb bit on stored function pointers before disassembly. For an overlay instruction at address `A`, use `text_file_start[slot] + A - 0x00200b80`; for an overlay data address `D`, use `data_file_start[slot] + D - 0x20010300`. Select the slot first: the same address can refer to unrelated functions.

See also: [Spatial PCM processing](spatial-audio.md).

See also: [Decoder PCM handoff](codec-pcm.md).

See also: [Resident CP audio dispatch](cp-resident-audio.md).

## Two different selectors

The application requests an overlay through `app_overlay_select` at `0x0c1a362c`, which calls the loader at `0x0c098908` and stores the selected ID at `0x200ce10c` on success. A separate selector in `a2dp_audio_init` at `0x0c1027cc` tests its second argument (`r7 ← r1`, comparisons starting at `0x0c1029ae`). These codec values are **neither overlay IDs nor Bluetooth wire identifiers**.

| Codec | Slot / example BL to selector | Codec value / record load instruction | Record file offset → data RAM | Initial fields (u32, u8, u8) |
| --- | --- | --- | --- | --- |
| SBC | 1 / `0x0c1a88d6` | `0x01` / `0x0c102b72` | `0x050c00` → `0x20010508` | 44100, 2, 16 |
| AAC | 4 / `0x0c1a8d78` | `0x02` / `0x0c1029ce` | `0x050eb0` → `0x20010538` | 44100, 2, 16 |
| LHDC / LLAC | 6 / `0x0c1a8d08` | `0x10` / `0x0c102b78` | `0x059c04` → `0x20018fe0` | 96000, 2, 24 |
| LHDC v5 | 8 / `0x0c1a8f66` | `0x80` / `0x0c1029ea` | `0x05a64c` → `0x20010480` | 96000, 2, 24 |

Each branch passes a source record, destination `0x20100300` and length `0x70` to the same copy-like routine at `0x0c1b5710`. Its final target is indirect. The record contains 40 bytes of fields, **14 consecutive odd pointers** at `+0x28..+0x5f`, and 16 zero bytes at `+0x60..+0x6f`. At `0x0c1029f2..0x0c102a09` the first 20 bytes of the active record are overwritten from the stack. The initial fields resemble sample rate, channel count and sample width; they do **not** establish the negotiated format or lossless playback.

At `0x0c102a0a`, `ldr r3,[r4,#0x50]` reads `0x201002d8 + 0x50 = 0x20100328`, exactly the active record's first function pointer. The following `blx r3` calls it. The third pointer (`+0x30`) leads to the MCU-facing queue wrapper, directly or, for SBC, via `0x00200cbc`.

The file-backed descriptors for SBC, AAC, LHDC and LHDC v5 start at
`0x050c00`, `0x050eb0`, `0x059c04` and `0x05a64c`, respectively.
The first six bytes initialize rate, channel count and sample width; they
are not negotiated values. The last 16 bytes at `+0x60..+0x70` are zero.
The [codec operations report](codec-operations.md) describes the 14
function pointers between `+0x28` and `+0x60`. Other descriptor bytes
are not assigned roles by this observation.

## From initialization to the decoder

| Slot | Init | MCU wrapper | Registration BL → veneer | CP callback | Input / output prefix, bytes |
| --- | --- | --- | --- | --- | --- |
| 1 | `0x002010e8` | `0x00201044` | `0x0020115a` → `0x002017e8` | `0x002011f8` | 16 / 24 |
| 4 | `0x00201090` | `0x00200d84` | `0x0020110a` → `0x00201ba0` | `0x00201284` | 12 / 20 |
| 6 | `0x00209554` | `0x00208e94` | `0x00209626` → `0x0020d208` | `0x00208c6c` | 16 / 24 |
| 8 | `0x00201130` | `0x00200da8` | `0x0020124a` → `0x00209320` | `0x00200b88` | 16 / 24 |

1. The four initializers load their odd callback address into `r0` and set `r1 = 2`. Each short bridge preserves `r0` and jumps through the literal `0x0c1038a9`. All four have the same bytes: `01 b4 02 48 84 46 01 bc 60 47 00 bf a9 38 10 0c`.
2. The common routine at `0x0c1038a8` stores the callback at `0x2010163c` and the mode at `0x20101641`. It passes `0x200c5f60` to a registration call; the word at `+4` (file `0x0179ec`) is `0x002008c1`.
3. Resident dispatcher `0x002008c0` checks the ready byte at `0x20101640`, loads the callback and calls it with `blx r3` at `0x002008da`. Zero return means reload and call again. A nonzero return exits the loop, not necessarily an error.
4. The callback reads a CP input frame, skips its internal prefix and writes into the output buffer after its prefix. On a partially filled output, the last two bytes of the prefix (`+0x12` for AAC, `+0x16` otherwise) contribute to the next write offset. These are **internal buffer layouts**, not headers on the Bluetooth link.

An SBC-specific path at `0x0020104a..0x0020107c` halves the requested length, calls `0x00200cbc`, then walks backwards, writing each 16-bit value twice to adjacent positions. This is consistent with mono-to-stereo duplication. The alternative path tail-calls the same helper without that expansion. The flag at `0x20100409` selects the path; its runtime value was not measured.

## Queue geometry and state transitions

The allocation path at `0x002c3e08` requests four blocks from `0x002c3dc8`. The table sizes match the strides and wrap arithmetic used on both sides.

| Stored pointer | Allocation | Evidence |
| --- | ---: | --- |
| `0x200102ec` | 800 B | 100 input descriptors × 8 bytes (offset, length); producer `0x002c3ea8`, peek `0x00200900`, advance `0x00200958` wraps 99 → 0. |
| `0x200102f0` | 36 B | 3 output descriptors × 12 bytes (state byte at +0, offset at +4, size at +8). |
| `0x200102f4` | 3,072 B | Shared input byte pool. The producer rounds frame placement to 4 bytes; descriptor count alone is not usable frame capacity. |
| `0x200102f8` | 3 × S | Output storage. `S` is the supplied slot size including the output prefix. The three offsets are 0, S and 2S. |

For mode 2, `0x00200850` initializes output states to **[0, 3, 3]**, with the CP writer at index 0 and MCU reader at 1. The normal sequence is:

- `0x002009a0`: CP acquires a free slot (0 → 1) or resumes one in state 1.
- `0x002009fc`: CP publishes (1 → 2) and advances the write index modulo 3.
- `0x002c4044`: MCU reads a pointer and size in state 2. State 3 instead yields a null pointer and zero length. No claim is made about what reaches the speaker during these initial empty reads.
- `0x002c40bc`: MCU releases either 2 or 3 back to 0 and advances the read index modulo 3.

## Reproduce

From the repository root, with Python and Capstone 5 installed:

```sh
python3 analysis/verify_cp_audio.py /path/to/unpacked.bin
```

The [checker](../analysis/verify_cp_audio.py) pins the unpacked SHA-256, reads the overlay directory and record literals, verifies pointer bounds, registration bridges and selected queue call sites, and prints all 56 operation addresses. It checks static anchors, not every branch or live device behavior. The remaining operations are not assigned names from pointer order alone.

The [codec operations follow-up](codec-operations.md) now assigns behavioral roles to all 14 slots, including the MCU list helpers, sample-count/discard roles and frame metadata. The roles are not original symbol names.
