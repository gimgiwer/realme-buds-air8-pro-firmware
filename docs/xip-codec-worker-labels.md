# Main XIP: CP slot-0 activation diagnostics

English | [Русский](xip-codec-worker-labels.ru.md) · [Byte evidence](byte-evidence.md) · [CP slot 0](cp0-code.md) · [Operator registry](xip-anc-worker-labels.md)

This pass types **160 bytes and five diagnostic formats** at unpacked file range `0x1a1c80..0x1a1d20` in **1.1.0.90**. Each string is loaded by a checked CP slot-0 local audio function. The range includes final NULs and confirmed alignment between strings, but not trailing alignment. These formats are not a list of supported activations.

| Format start (file) | Verified reader, CP slot-0 instruction VA |
| --- | --- |
| `0x1a1c80` | `0x00208ef4`, `afun_softmax` dtype diagnostic. |
| `0x1a1cb4` | `0x00208f96`, `afun_qcvt` dtype diagnostic. |
| `0x1a1ccc` | `0x00208fc6`, `afun_relu` dtype diagnostic. |
| `0x1a1ce8` | `0x00209012`, `0x00209036` and `0x00209086`: shared dtype format with separate PReLU, tanh and sigmoid tags. |
| `0x1a1d00` | `0x002090e4`, `enn_get_afun` selector diagnostic. |

See also: [XIP voice DSP and audio labels](xip-voice-dsp-labels.md).

## From a local layer to an activation routine

The CP slot-0 graph setup calls the activation resolver at `0x00208570` and stores its result in the layer instance at +`0x40` on `0x00208576`. The linked CONV1 run callback reads that field at `0x00208e1e` and can call it at `0x00208e2c`. This is a separate dispatch from the operator constructor registry.

The resolver checks an unsigned selector against 9 at `0x002090ca`, then uses a ten-byte TBB at `0x002090ce`, with PC base `0x002090d2`. The table occupies `0x0261fa..0x026204` in the input file; destinations are the PC base plus twice each unsigned byte. This table is a code-use witness outside the 160 annotated Main XIP bytes. These execution addresses are meaningful **only in CP slot 0**.

| Selector | What this resolver returns |
| ---: | --- |
| 0 | Null directly, without choosing an activation routine. |
| 1 | `0x00208f0d`, tagged `afun_qcvt`. |
| 2, 3 | Selector diagnostic, then null. Values above 9 also use this path. |
| 4, 5 | `0x00209079` / `0x00209029`, tagged sigmoid / tanh. |
| 6, 7 | `0x00208fad` / `0x00208fdd`, tagged ReLU / PReLU. |
| 8 | `0x00208eed`, a stub that returns zero immediately. |
| 9 | `0x00208ef1`, a softmax-labelled diagnostic stub. |

The softmax-labelled target logs the dtype message and returns `0x80000010`; it does not calculate softmax at this target. The ReLU-labelled routine performs type checks and returns, without a sample transform in that routine. Neither observation establishes what a different overlay or a fused operation elsewhere implements. Labels and resolver entries do not show which activation ran on a device.

Run `python3 -B analysis/verify_xip_codec_worker_labels.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_codec_worker_labels.py) validates the digest, exact text boundaries, diagnostic readers, local consumer edge, ten table offsets and returned pointers. It does not execute the firmware or load an external model.
