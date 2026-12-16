# Main XIP: the five-input, one-output voice graph boundary

[Русский](xip-voice-graph-interface.ru.md) · [Graph routes](xip-voice-route-buffers.md) · [Voice module registry](voice-module-registry.md) · [Workspace sizing](voice-workspace-sizing.md)

The stock XIP graph has a five-input, one-output boundary. The five stored input keys are not in the same order as the format converter's ports. The graph binds module ports by stream and domain, so this order difference changes the relation between handed-in lane positions and module port positions. It does not identify microphones or establish a runtime schedule.

## From the stock constructor to the boundary header

The CP constructor's load at `0x002077da` uses file word `[0x024a44,0x024a48)` to obtain `0x2c21f0b8`. The store at `0x002077e4` passes that pointer in the setup record at +0x0c; the existing XIP module-array pointer uses the separate +0x10 field. At `0x0020796c..0x00207986` the setup helper forwards those fields through veneer `0x0020e150` into XIP builder `0x0c107b78`. The builder reads the interface pointer from +0x0c and passes it to the layout helper `0x0c1076dc` through the call at `0x0c107d30`. Neither the workspace records nor the CP-only module list are the source of this XIP header.

The header starts at file `0x2070b8`. It points to `0x2c21f0c4`, the first ten-byte row. The directly consumed halfwords at +0x06 and +0x08 give **5 input rows** and **1 output row**. The intervening halfword at +0x04 is zero in this image; no independent function is assigned to it here. The input path loads the row pointer at `0x0c1077c2` and uses an indexed stride of 10 at `0x0c1077c8..0x0c1077cc`. It stores each returned descriptor at its boundary index in the +0xb0 vector at `0x0c1077b6`.

## Boundary rows and the lane order that follows

The same row representation as in the module route report is used: five little-endian halfwords, tag, stream, domain, format and group. The tag is 0 for each of the top five rows and 1 for the last row in the stock bytes. Group values here are declarations in those rows, not proof of a physical allocation or a direct read by the output lookup.

| Row file offset | Boundary direction | Stream | Domain | Format | Group |
| --- | --- | --- | ---: | --- | ---: |
| `0x2070c4` | Input 0 | `0x0001` | 0 | `0x0200` signed halfword | 0 |
| `0x2070ce` | Input 1 | `0x0002` | 0 | `0x0200` signed halfword | 0 |
| `0x2070d8` | Input 2 | `0x0000` | 0 | `0x0200` signed halfword | 0 |
| `0x2070e2` | Input 3 | `0x0101` | 0 | `0x0200` signed halfword | 0 |
| `0x2070ec` | Input 4 | `0x0200` | 0 | `0x0200` signed halfword | 0 |
| `0x2070f6` | Output 0 | `0x1400` | 0 | `0x0403` binary32 | 1 |

The separate [RAM1 handoff](ram1-voice-pcm-handoff.md) calls the voice interface with near arrays **A, B, C, E** and far array **D**. The [CP0 frame dispatch](cp0-voice-frame-dispatch.md) establishes the flattened pointer order **A, B, C, E, D** from `0x002076d4..0x002076e8` and its positional import at `0x00207c1c..0x00207c2e`. The linked XIP ingress helper preserves that position when handing off descriptors at `0x0c107a0e..0x0c107a30`. Joining those five positions to the stored input rows gives:

```text
Boundary index       0       1       2       3       4
Handed-in label      A       B       C       E       D
Boundary key      0x0001  0x0002  0x0000  0x0101  0x0200
Converter key     0x0000  0x0001  0x0002  0x0101  0x0200
Converter label      C       A       B       E       D
```

All keys above are in domain 0. The converter's independently mapped input rows start at `0x207048`. The module port builder compares the two key fields at `0x0c107af6..0x0c107b06` and stores the matched descriptor at `0x0c107b0e`. This permutation reflects the key match, not movement of the samples by a sort. A through E are logical producer buffers; “far” is an interface role, not a physical or external acoustic source assignment.

For the requested output, the layout builder begins at row pointer + 10 × input count, then reads the stream and domain at `0x0c1078b0..0x0c1078da` and installs the first matching descriptor at `0x0c1078e2`. Its target `(0x1400, 0)` matches the mapped XIP DRC output. The finder compares neither format nor group. This boundary is distinct from the separate [CP0 spectral interface](cp0-voice-route-rows.md), which also has five inputs and one output but uses different keys and formats.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x024a44,0x024a48)` | CP setup literal pointing to the XIP boundary. |
| `[0x2070b8,0x2070c2)` | Header prefix through the last proven count field. |
| `[0x2070c4,0x207100)` | Six boundary rows, each 10 bytes. |

These ranges add 74 bytes. The two bytes at `[0x2070b6,0x2070b8)` and the trailing halfword at `[0x2070c2,0x2070c4)` stay unclassified. Run `python3 -B analysis/verify_xip_voice_graph_interface.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_voice_graph_interface.py) verifies the pinned stock code and data and joins the boundary and converter keys; it does not execute the graph.
