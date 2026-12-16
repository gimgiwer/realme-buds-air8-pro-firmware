# A2DP codec operations and frame metadata

[Русский](codec-operations.ru.md) · [CP registration and queues](cp-audio.md)

In **1.1.0.90** the MCU keeps a linked list of encoded frames **before** the CP input ring. Its frame count and sample count are different quantities. For example, 1,024 queued samples correspond to eight SBC list entries but just one AAC entry. The LHDC builds ask their decoder for the conversion factor.

See also: [Codec data tables](codec-data-map.md).

See also: [SBC and AAC overlay data](sbc-aac-data.md).

## Reading the 14 operations

Indices are zero-based. Operation *n* is the Thumb word at descriptor offset `0x28 + 4n`, or at `0x50 + 4n` relative to the main context `0x201002d8`. These are **behavioral labels**, not reconstructed source symbols. Addresses are instruction aliases. The [descriptor checker](../analysis/verify_cp_audio.py) prints all 56 targets.

| Index | Record offset | Observed behavior and evidence |
| ---: | --- | --- |
| 0 | `+0x28` | Initialize the selected codec. MCU indirect call at `0x0c102a0c`. |
| 1 | `+0x2c` | Tear down codec state. All four call `0x0c103904` through bridges. The MCU calls operation 1 at `0x0c101ce6` just before clearing the active record. |
| 2 | `+0x30` | MCU-side decode wrapper, not the registered CP callback. |
| 3 | `+0x34` | Prime frame metadata. The MCU tests and clears context byte `+0xa8` before calling this at `0x0c101976`. All four converge on `0x0c1021f8`; SBC first checks for `0x9c` at payload offset 1. |
| 4 | `+0x38` | Stage encoded data. The next call at `0x0c101980` receives the same three arguments. Each codec has a path to `list_append`; an incoming packet need not map one-to-one to a list node. |
| 5 | `+0x3c` | Packet discard / resynchronization. SBC checks the subframe index at `+8` and uses the group size at `+10`; AAC removes the requested number of entries. Both LHDC wrappers instead request a CP queue reset and tail-call operation 7 with the target from context `+0x1a`. |
| 6 | `+0x40` | Seek a matching frame by dropping nonmatching list heads. The MCU passes a key and mask at `0x0c1022b2`. |
| 7 | `+0x44` | Trim to a target list length, **not** by a requested number of samples. AAC also frees a pending frame at target zero if present. |
| 8 | `+0x48` | Write the queued sample count through the caller's pointer. MCU dispatch at `0x0c102122`. |
| 9 | `+0x4c` | Discard whole sample blocks. All four reference their own `a2dp_audio_*_discards_samples` diagnostic. Dispatch at `0x0c102116`. |
| 10 | `+0x50` | Copy the first frame's key. On an empty list, clear three output words. Dispatch at `0x0c10230e`. |
| 11 | `+0x54` | All four contain only `00 20 70 47` (`movs r0,#0; bx lr`). The intended role is unknown. |
| 12 | `+0x58` | Free the payload, then the record, via `0x002c3d6c` (`a2dp_audio_heap_free`). The payload pointer is at `+8` for AAC and `+12` otherwise. |
| 13 | `+0x5c` | Channel selection. Slot 6 calls `0x0020a00c`; slot 8 translates inputs 0, 1, 2, 3 to 0, 0, 1, 2 via file `0x05a6bc` before calling `0x00206de4`. No left/right labels inferred. |

## Comparing frames and counting samples

Operation 4 copies a 16-bit field from the caller's `+4` to record `+0` and a 32-bit field from `+8` to `+4`. They look like sequence and timestamp fields. Operation 6 compares **different subsets** by codec:

- AAC: mask `0x01` checks the halfword at `+0`; `0x02` checks the word at `+4`. If no head remains, the pending frame at `[0x20100478]` can still match. See `0x00200fbc..0x00201028` in slot 4.
- SBC and both LHDC slots: masks `0x01`, `0x04`, `0x08` check halfwords at `+0`, `+8`, `+10`. Operation 10 returns the word at `+4` too, but these comparison loops do not use it. See `0x00201000` (1), `0x00209156` (6), `0x0020106c` (8).

Operations 8 and 9 use opposite shifts by 7 (SBC) or 10 (AAC). Slots 6 and 8 call `lhdcGetSampleSize` at `0x00209f20` and `lhdcv5_util_dec_get_sample_size` at `0x00206cc0`, respectively. Operation 9 checks alignment before removing entries. An aligned request larger than the queued sample count returns `-6`. These counts describe the staging list, not the audio already buffered in the CP or a measured playback delay. The [latency-factor audit](a2dp-latency-factor.md) shows where the orchestrator compares this count against derived thresholds.

## Verification

Run `python3 analysis/verify_codec_operations.py /path/to/unpacked.bin` with Capstone 5. The [checker](../analysis/verify_codec_operations.py) verifies the image digest, named list helpers, selected calls, sample arithmetic, stub bytes and field offsets. In particular, it follows calls past the overlay bridges to MCU wrappers for `list_begin`, `list_length`, `list_node`, `list_remove` and `list_append`. It does not execute the image or establish the runtime selection of a branch.
