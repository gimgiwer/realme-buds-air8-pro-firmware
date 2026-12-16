# CP slot 0: Elevoc and ENN executable entry points

[Русский](cp0-code.ru.md) · [Slot-0 data](cp-model-map.md) · [Call audio](call-audio.md) · [Byte evidence](byte-evidence.md)

This pass on **1.1.0.90** starts from pointers written or consumed by the ordinary Elevoc path. It does not infer a function start at every plausible Thumb instruction. The slot-0 text interval is `0x01dca8..0x02b3b8` in the unpacked file. Execution aliases below start at `0x00200b80`; add `0x1fe00000` to use the walker's RAM view. The same execution address in another overlay can mean a different function.

See also: [CP slot 0 library boundaries](cp0-tail.md).

See also: [Voice DSP buffer reset](xip-voice-buffer-reset.md).

See also: [CP0 beamformer and noise-suppression routes](cp0-voice-route-rows.md).

See also: [CP0 layer scheduling and history moves](cp0-layer-run-state.md).

## The call plugin's eight entries

The resolver at `0x0c104fe8` loads the vtable at `0x200cce04`, calls its +0x14 entry, and returns descriptor `0x2c21e5d4` on a matching name. That descriptor points back to the same vtable. The main call path uses the returned descriptor, including the +0 initializer at `0x002b2d22..0x002b2d28`.

| Vtable offset | Cleared entry | Static evidence |
| --- | --- | --- |
| +0x00 | `0x0020771c` | `xtm_ecns_dc_init`; checks 8 or 16 kHz, format `0x0200` and input count 4. |
| +0x04 | `0x00207668` | Returns zero immediately; no broader role assigned. |
| +0x08 | `0x00207698` | `process`; main call PCM reaches it via `0x002b2f88..0x002b2f8a`. |
| +0x0c | `0x00207694` | `co_process`; tail branch to `0x00207e00`. Module iteration calls a registered callback at `0x00207e30`. |
| +0x10 | `0x00207690` | Parameter setter; ordinary parameter calls at `0x002b2ed4..0x002b2ede`. |
| +0x14 | `0x0020766c` | Returns metadata pointer used by the resolver. |
| +0x18 | `0x0020768c` | Tail branch to `0x00207e98`, which copies 28 bytes; field meanings not assigned. |
| +0x1c | `0x00207674` | End routine; called via `0x002b2fa0..0x002b2fa2`. |

The two slot-0 module callback triples in [the data map](cp-model-map.md) supply six other roots. The `bf_3mic_vpu` constructor at `0x00205670` installs its table at `0x00205690`; its other two entries are `0x00205730` and `0x002056f0`. **`0x00205678` is inside this constructor**, not its entry. The `ns_3mic_vpu` constructor at `0x002070c4` installs its table at `0x002070ea`; the other two entries are `0x0020722c` and `0x002071c4`. These assignments identify executable entries; they do not prove that every callback ran in a particular call.

## Four ENN operator constructors and their run callbacks

The main Elevoc init calls `0x00207638` at `0x002b2c7a`. It passes four descriptor pointers from `0x200cc5a8` through `0x0020e0f0` to the registry at `0x0c108be0`. The registry copies 12-byte records to `0x20101968`. Later lookup compares an operator ID and calls its +4 entry via `0x0c108d3e..0x0c108d44`. Each constructor installs a run pointer at instance +0x44. The CP graph loop loads and calls that field at `0x0020887e..0x00208882` and `0x002088d2..0x002088d6`.

| Registry label | ID | Constructor | Instance run callback |
| --- | --- | --- | --- |
| [CONV1](cp0-conv1-operator.md) | `0x0002` | `0x00208b6c` | `0x00208d1c` |
| [RESHAPE](cp0-reshape-vmul.md) | `0x0105` | `0x0020912c` | `0x00209138` |
| [GRU](cp0-gru-operator.md) | `0x000d` | `0x00209248` | `0x002092c0` |
| [VMUL](cp0-reshape-vmul.md) | `0x010a` | `0x00209684` | `0x00209460` |

The adjacent init entry `0x00207644` registers the model provider `0x002075b8` through `0x0020e180`. The provider pointer is stored at `0x20101964`; the ordinary model lookup veneer at `0x0020e1f0` reaches a call through it at `0x0c108b18`. This verifies the link to the package lookup without inspecting any tensors.

## One bounded switch and eight data annotations

The slot-0 ENN graph setup checks `CMP r0, #3` and branches away on unsigned higher before `TBH` at `0x0020844e` (walker `0x2000844e`). Its four little-endian halfwords are `0x000f, 0x0148, 0x0004, 0x0136`. Adding twice each entry to `0x00208452` gives `0x00208470, 0x002086e2, 0x0020845a, 0x002086be`. Treat exactly the four halfwords as data; they are not executable instructions.

| Half-open unpacked range | Annotation |
| --- | --- |
| `0x02557a..0x025582` | ENN four-entry storage-kind switch table |
| `0x2065d4..0x2065dc` | ECNS plugin descriptor, pointing to RAM vtable and config |
| `0x207300..0x20730c` | CONV1 operator record |
| `0x20737c..0x207388` | GRU operator record |
| `0x207408..0x207414` | RESHAPE operator record |
| `0x207438..0x207444` | VMUL operator record |
| `0x24252c..0x24253c` | Four operator record pointers |
| `0x242d88..0x242da8` | Eight ECNS vtable entries |

**Check:** `python3 analysis/verify_cp0_code.py unpacked.bin` (Capstone 5). `WALK_ROOTS` lists 26 exact slot-0 roots, including the two still-valid old roots. In a trial with the corrected roots and this one bounded switch, the walk increased from **1,766** to **23,182** CP0 instruction-candidate bytes. This counts distinct bytes reached by a static walk, not bytes with known function-level behavior or blocks observed on hardware.
