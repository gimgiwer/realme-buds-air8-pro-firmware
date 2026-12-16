# SBC and AAC: local PCM widening and AAC arena callbacks

English | [Русский](sbc-aac-kernels.ru.md) · [Overlay data and backend setup](sbc-aac-data.md)

Firmware **1.1.0.90** contains three **local** PCM widening loops in the SBC and AAC-LC CP overlays. These are separate from the [MCU-side widening loop](codec-pcm.md). Two AAC arena callbacks also have proven indirect callers in the local wrapper. This pass does not inspect the decoder bodies beyond the ROM boundary.

See also: [AAC local PCM staging](aac-pcm-local-staging.md).

See also: [SBC PCM work record and output prefix](sbc-pcm-work-record.md).

## PCM before the output slot is published

These branches check the configured output-width byte at context +5 and stream-width byte at +0x2d. The widening branches below require **both** to equal 24. That is a code condition, not evidence that the stock SBC or AAC configuration takes it. The [common setup](codec-pcm.md) normally replaces the stream-width byte from the SBC or AAC record with 16.

| Slot | CP worker | Local widening loop heads | Local byte-count update |
| --- | --- | --- | --- |
| 1 SBC | `0x002011f8` | `0x00201414`, `0x00201444` | Doubles the backend's byte-count halfword at work record +6: `0x00201424..0x00201428`, `0x00201454..0x00201458`. The output prefix accumulates bytes at +0x16. |
| 4 AAC-LC | `0x00201284` | `0x00201502` | Changes this block's byte count from `2 × samples × channels` at `0x00201420..0x00201428` to `4 × samples × channels` at `0x00201514`. The output prefix accumulates bytes at +0x12. |

All three loops read a **signed 16-bit halfword**, shift the sign-extended value left by eight, and store a 32-bit word. They step backwards through the same buffer so the larger stores do not overwrite unread samples. The numerical result is exactly `sample × 256` for signed 16-bit input, with eight zero low bits. This is widened PCM, not additional decoder precision, a measured DAC resolution, or lossless playback. Both workers already call the resident output publisher `0x002009fc`; this report concerns the sample representation they prepare, not the existing queue transitions.

## AAC arena callbacks

The AAC initializer stores three odd Thumb pointers into the local record at `0x2010045c` from `0x002010f0..0x00201102`:

| Record offset | Local CP entry | Confirmed role |
| --- | --- | --- |
| +0 | `0x00200c00` | Allocate a requested byte count using the retained arena handle. The ordinary local decoder-handle constructor obtains 20 bytes through this callback at `0x00201976`. |
| +4 | `0x00200bf0` | Release through the same arena handle. On open failure the local constructor calls it at `0x002019d0`; local teardown calls the copied pointer at `0x00201a1c`. |
| +8 | `0x00201240` | Allocate a size product and zero the allocated range on success, via `0x0020124a..0x0020126c`. The check does not claim that every stream reaches this variant. |

The argument record passed into the AAC backend also includes the local copy and fill addresses. PC-relative loads at `0x002018fa` and `0x00201908` supply `0x002b0299` and `0x002b028d`, the odd targets for the [RAM1 shims](ram1-utilities.md). The last local call in this wrapper is `0x00201916` to the known veneer `0x0035c058`. This shows which helpers are passed across the boundary, not the backend's calls or decoder algorithms.

## Exact slot-text literals

All spans are half-open in the unpacked file. Each word has a verified PC-relative load.

| Span | Bytes | Annotation |
| --- | ---: | --- |
| `[0x02b6ac, 0x02b6b4)` | 8 | `sbc-audio-work-context-literals` |
| `[0x02b8c0, 0x02b8c4)` | 4 | `sbc-host-channel-selector-literal` |
| `[0x02bcd4, 0x02bce0)` | 12 | `sbc-cp-output-worker-literals` |
| `[0x02bcfc, 0x02bd00)` | 4 | `sbc-cp-channel-selector-literal` |
| `[0x02c114, 0x02c118)` | 4 | `aac-release-arena-literal` |
| `[0x02c140, 0x02c144)` | 4 | `aac-allocate-arena-literal` |
| `[0x02c798, 0x02c79c)` | 4 | `aac-zero-allocation-arena-literal` |
| `[0x02ca7c, 0x02ca8c)` | 16 | `aac-cp-output-worker-literals` |
| `[0x02ce38, 0x02ce40)` | 8 | `aac-local-copy-fill-callback-literals` |

The exact SBC call at `0x00201496` enters the [already verified terminal helper](cp0-tail.md). Suppressing fall-through at **this one site** removes 46 false candidate bytes after its instruction: SBC changes from 3,094 to **3,048** candidate bytes, with no new roots. Adding the two grounded AAC arena roots changes AAC from 3,862 to **3,912**, with 50 newly reachable candidate bytes. The nine spans add **64 typed bytes**, disjoint from both walks. The rest of the adjacent material is not reclassified by this pass.

**Reproduce:** `python3 analysis/verify_sbc_aac_kernels.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_sbc_aac_kernels.py) reads the known image only; it does not run device code or a backend.
