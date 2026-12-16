# Main RAM1: memory shims, flash geometry and audio task lifecycle

English | [Русский](ram1-utilities.ru.md) · [Firmware map](firmware-map.md)

The formerly unclassified RAM1 range `[0x00214e, 0x0048b8)` in **1.1.0.90** contains ordinary utility code and literals. This pass proves nine entries in this range and its immediate neighbors, plus ten disjoint data spans. File offset `0x0020b0` maps to the RAM1 instruction alias `0x002b0200` and load address `0x200b0200`; the two address views differ by `0x1fe00000`. All file spans are half-open.

| Observed role | RAM1 instruction entry | XIP veneer | Example callsite |
| --- | --- | --- | --- |
| Byte-fill shim used for PCM | `0x002b028c` | `0x0c1b5ce0` | `0x0c100f04` |
| Byte-copy shim used for PCM | `0x002b0298` | `0x0c1b5710` | `0x0c100ed2` |
| Query NOR geometry | `0x002b084c` | `0x0c1b5c70` | `0x0c079fcc` |
| Align within a mapped NOR window | `0x002b08a8` | `0x0c1b5590` | `0x0c13dd18` |
| Bounded copy of cached flash information | `0x002b095c` | `0x0c1b5ba0` | `0x0c0fd5a8` |
| Read cached NOR capacity | `0x002b0e88` | `0x0c1b5f60` | `0x0c094970` |
| Register CP task | `0x002b28a0` | `0x0c1b5f80` | `0x0c1038d2` |
| Release CP task | `0x002b2960` | `0x0c1b65e0` | `0x0c103908` |
| Queue a CP notification | `0x002b2a08` | Direct RAM2 call | `0x002c407a` |

The eight veneers save `r0`, load an odd instruction pointer from veneer +12, move it to `ip`, restore `r0`, then branch via `bx ip`. The table gives even instruction addresses without the Thumb bit.

See also: [RAM1 voice and timing routines](ram1-audio.md).

## Memory and flash support

- **Two actions through the same address.** The fill and copy shims read the literal `0x2200ff58` and branch to the function pointers at +0x30 and +0x34, respectively. Their argument roles are evident in the [CVSD path](cp0-tail.md): `0x0c100efe..0x0c100f04` passes a PCM buffer, zero and 120 bytes; `0x0c100ec8..0x0c100ed2` passes a destination, source and 120 bytes. These are dispatch shims, not the bodies of the two runtime routines. The checked callsites do not establish overlap semantics for the copy shim.
- **Geometry is not partitioning.** Device geometry records at `0x200b96f8` have stride `0x24`. When the relevant output pointers are present, `0x002b084c` returns the cached capacity at record +0x18, constants `0x8000` and `0x1000`, and the cached word at +0x1c. The separate scalar capacity getter reads the same +0x18. The cached-information copy starts at record +4 and caps the requested byte count at 18 before calling the copy shim. No meaning is assigned to all of the copied fields.
- **Alignment uses a verified table.** At `0x002b08be..0x002b08dc`, the helper scans four alias bases for the selected device. A valid address is at least the base and below base plus cached capacity. It subtracts the matching base, clears the low 15 or 12 bits, and adds that base back for the requested 32 KiB and 4 KiB alignment outputs. The in-image table actually contains three rows of four words. These are address aliases and access granularities, not evidence for additional physical flash chips or new partition boundaries.

## CP task lifecycle

For [A2DP task 0](cp-resident-audio.md), the registrar accepts task indices 0 through 8. At `0x002b28d2` it marks the selected free record as 1, copies the four callback fields at +4 through +0x10, and publishes state 2 at `0x002b28f8`. A used record returns −2; an out-of-range index or null record argument returns −1. The release function clears three fields (+4, +8, +0x0c), sets state 3, then checks all nine 20-byte records for states 1 and 2 at `0x002b299c..0x002b29ac`. It takes the shared shutdown branch only when none are in those states and the CP online byte is set; it clears the selected state byte at `0x002b29be`. The +0x10 word is not explicitly zeroed there. The adjacent notification helper is the distinct one-byte handoff, not a decoded PCM transfer.

## Byte evidence

| Unpacked range | Bytes | Annotation |
| --- | ---: | --- |
| `[0x002144, 0x002148)` | 4 | `ram1-rom-table-fill-selector` |
| `[0x002150, 0x002154)` | 4 | `ram1-rom-table-copy-selector` |
| `[0x00274c, 0x002758)` | 12 | `ram1-flash-geometry-literals` |
| `[0x0027c8, 0x0027d8)` | 16 | `ram1-flash-mapped-alignment-literals` |
| `[0x002848, 0x002854)` | 12 | `ram1-flash-info-copy-literals` |
| `[0x002d48, 0x002d4c)` | 4 | `ram1-flash-cached-size-literal` |
| `[0x0047f4, 0x004810)` | 28 | `ram1-cp-job-registration-literals` |
| `[0x0048b0, 0x0048b8)` | 8 | `ram1-cp-job-teardown-literals` |
| `[0x004914, 0x004920)` | 12 | `ram1-cp-job-notify-literals` |
| `[0x00a568, 0x00a598)` | 48 | `ram1-flash-alias-base-table` |

Each literal word has a verified PC-relative load; the alias table has an independently bounded indexed walk. The Thumb census stops at six checked unconditional diagnostic calls to the [previously verified terminal helper](cp0-tail.md), not at all calls. In the trial, RAM1 rose from 10,638 to 11,308 candidate instruction bytes. Inside the assigned interval there are 584 candidate instruction bytes and 84 typed data bytes; the other 9,422 bytes are not classified by this pass. The ten spans above total 148 bytes and do not intersect the code candidates. This does not imply the candidate instructions ran on the device.

**Reproduce:** `python3 analysis/verify_ram1_utilities.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_ram1_utilities.py) only reads the known unpacked image.
