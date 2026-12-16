# CP slot 0: call PCM frame sizing and loss concealment

English | [Русский](cp0-tail.ru.md)

In firmware **1.1.0.90**, call-frame resizing, CVSD shims and the shared PCM loss-concealment path have entries in CP text slot 0. The evidence below covers unpacked file offsets `[0x026806, 0x02b1d8)`, corresponding to CP instruction addresses `[0x002096de, 0x0020e0b0)`. These are static call paths, not observations of calls or audio on a device.

See also: [Resident codec-overlay audio utilities](cp0-audio-utilities.md).

## Entrypoints behind XIP veneers

The MCU calls the XIP veneers in the middle column. Each saves `r0`, loads an odd CP target from the word at veneer +12, transfers it to `ip`, restores `r0` and branches with `bx ip`. The table lists even instruction addresses, without the Thumb bit. The last column gives one verified `bl` or tail branch per root.

| Role | CP entry | XIP veneer | MCU callsite |
| --- | --- | --- | --- |
| Frame-size state allocation | `0x002096e8` | `0x0c1b58e0` | `0x0c100350` |
| Frame-size state release | `0x002097e0` | `0x0c1b59d0` | `0x0c100482` |
| Capture frame adapter | `0x00209838` | `0x0c1b5bf0` | `0x0c100500` |
| Playback frame adapter | `0x002098f0` | `0x0c1b5770` | `0x0c100530` |
| CVSD state initialization shim | `0x00209a90` | `0x0c1b5f30` | `0x0c100e18` |
| CVSD encoder shim | `0x00209aac` | `0x0c1b6180` | `0x0c100e70` |
| CVSD decoder shim | `0x00209ac8` | `0x0c1b6300` | `0x0c100f34` |
| Concealment state initialization | `0x00209c40` | `0x0c1b63e0` | `0x0c0e114a` |
| Concealment on missing PCM | `0x0020d49c` | `0x0c1b59f0` | `0x0c0e120c` |
| Receipt of decoded PCM and recovery | `0x0020de44` | `0x0c1b5cb0` | `0x0c0e11ce` |

### Frame adapter and CVSD shims

The adapter allocates a 72-byte state. The capture callback is installed at +0x40 at `0x0020976a` and playback at +0x44 at `0x002097ae`. Both sides call the same sample-buffer helper `0x002099b4`: it appends or drains a block and retains leftover samples via counts at +4 and +8. It returns 0 when a block stays incomplete (`0x00209a3c`); the two completed-block paths return 1 and 2 (`0x00209a30`, `0x00209a70`). Capture calls its processor via `blx r3` at `0x002098b8` on result 1, requiring the optional second input buffer also to report 1 when present. Playback does likewise at `0x0020991c` after result 1. This is sample **reblocking**, not sample-rate conversion. The stock initialization inspected in [call audio](call-audio.md) disables the optional reblocking; the entries being linked does not imply they ran.

The CVSD shims select separate state addresses `0x200c8130` for encoding and `0x200c8100` for decoding. Initialization calls both ROM veneers (`0x0035c068` and `0x0035c070`), while encode/decode tail-call `0x0035c078` / `0x0035c080`. Their literal tail pointers are `0x000336f1`, `0x00033711`, `0x00033731` and `0x00033c51`; the routines beyond those pointers are outside this analyzed image.

### Shared decoded-PCM concealment

- **Same core, different front ends.** Both mSBC and CVSD initialize through `0x0c0e1130` (calls at `0x0c100910` and `0x0c100e1e`); it allocates 0x718 bytes and passes +0x10 to the CP initializer, which clears 0x708 bytes. The two successful-decode paths call `0x0c0e11b8` at `0x0c100c96` / `0x0c100f3e`; the PCM fallback branches call `0x0c0e11f8` at `0x0c100d0c` / `0x0c100f18`.
- **60 versus 120 samples.** The 8 kHz branch passes 60 input samples to a converter before the core and 120 internal samples to a second converter for output, on both successful-decode and fallback paths. The 16 kHz mSBC branch calls the core directly on the 120-sample block. Both paths represent 7.5 ms of PCM per core call, not the over-the-air framing or measured latency.
- **Recovery is more than inserting zeros.** The fallback core increments a consecutive counter at state +0x6f0 (`0x0020d4c0..0x0020d4d8`), and the decoded-PCM core reads and, when nonzero, resets it (`0x0020de6e..0x0020de88`). On the initial recovery path it takes one of two window pairs from [CP data slot 0](cp-model-map.md): the 120-entry pairs at file `0x050544` and `0x05066c`, or the 8-entry pair at `0x05065c` and `0x050784` (selected on that branch when signed state +0x6d6 equals 0x7fff). One weight rises and the other falls. Per-index sums equal 32767 or 32768 for the long pair and exactly 32768 for the short one. The loop at `0x0020ded6..0x0020df0c` multiplies two signed halfword samples by the weights, sums and rounds them with saturating arithmetic, and stores the blended halfword. This is fixed-point crossfading in the PCM recovery path, not an assertion about its audible effect.

## Exact tail classification

Adding the ten veneer-backed roots gives the conservative slot-0 walk **18,610 instruction-candidate bytes** in the 18,898-byte interval. The remaining **288 bytes** are 63 directly PC-loaded words (252 bytes) and 18 word-aligning Thumb NOP halfwords (36 bytes), grouped into 29 disjoint islands. The [verifier](../analysis/verify_cp0_tail.py) records both ends of each island and one literal-load instruction per word. The whole slot's instruction-candidate count moves from 23,182 to 41,812; byte classification does not mean full function-level interpretation.

The walk stops fall-through at 13 checked **unconditional** calls to `0x002b4a48`, not at every external call. Otherwise 56 literal/padding bytes in this interval are counted as instructions. The helper calls `0x002b547c` at `0x002b4a96`. Treating the inner routine's callees as returning, a bounded control-flow walk finds no return or indirect branch out; its sole terminal instruction is a self-loop at `0x002b55c8`. The checker reads the known unpacked image and does not execute the firmware:

```sh
python3 analysis/verify_cp0_tail.py unpacked.bin
```
