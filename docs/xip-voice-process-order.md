# Main XIP: voice input preparation, module order and output samples

English | [Русский](xip-voice-process-order.ru.md) · [Module registry](voice-module-registry.md) · [XIP interface rows](xip-voice-graph-interface.md) · [CP0 frame dispatch](cp0-voice-frame-dispatch.md)

In firmware **1.1.0.90**, the normal voice process path first runs the separate input plugin, then visits the eight positions of the XIP module array in stored order, then hands graph outputs to an XIP sample adapter. The list includes a null-object CP placeholder, not eight local DSP callbacks. This is the checked order on the ordinary successful path, not evidence that every filter was enabled or ran on a device.

## The input plugin runs before scene analysis

The CP process wrapper at `0x00207698` assembles an ordered vector of four near-buffer pointers and the first separate reference pointer (`0x002076d4..0x002076e8`). The corresponding [stock XIP boundary rows](xip-voice-graph-interface.md) are in domain 0, with stream keys `0x0001, 0x0002, 0x0000, 0x0101, 0x0200`, all format `0x0200`. Those are logical row positions, not physical microphone labels. The format-conversion module has its own different port order, resolved by key, not by sharing this vector unchanged.

The XIP setup loads the input plugin table pointer at `0x0c107d4e` and calls its constructor at `0x0c107ddc`. The separate object, binding pointers and counts are retained at parent `+0x88`; they are not added as a ninth element of the main module array. The CP worker fills 12-byte caller frame views at context `+0xb4` and then calls `0x00207c32 → 0x0020e210 → 0x0c1079ec`. The XIP helper copies each 12-byte view to offset +8 of the matching plugin input descriptor and puts the already bound graph input descriptor in the second half of the same pointer vector (`0x0c107a0e..0x0c107a30`). It then tail-calls the plugin's method table **+4** at `0x0c107a40..0x0c107a42`, stock method `0x0c1080a4`. This step copies descriptor views and calls the [separate input processor](xip-input-plugin-process.md); the preparer does not itself run the filter arithmetic.

## Why the main list has this order

The [registry records](voice-module-registry.md) are copied as eight consecutive 24-byte records at `0x0c107c72..0x0c107c96`. The builder at `0x0c107a44` takes one record per position, stores the resulting descriptor in the pointer array at context `+0xa8`, and advances the record pointer by 24 at `0x0c107b30`. The normal CP worker reads the count at `+0xa4`, starts index zero at `0x00207c44`, and takes entries from that same pointer array at `0x00207c66..0x00207c74`. For non-null objects it takes method **+4** and calls it with the module's bound port vector at `0x00207c4c..0x00207c52`. Index advance happens at `0x00207c5a..0x00207c64`, not by walking the producer graph or the parameter directory.

| Position | Module ID | Normal action or local process entry |
| ---: | --- | --- |
| 0 | `0x010c00` | Scene analysis `0x0c107228` |
| 1 | `0x000300` | Format conversion `0x0c105914` |
| 2 | `0x010000` | Time-to-frequency analysis `0x0c108634` |
| 3 | `0x020000` | LEC `0x0c106994` |
| 4 | `0x000100` | Null object; separate CP handoff path |
| 5 | `0x010010` | Frequency-to-time synthesis `0x0c108770` |
| 6 | `0x010b00` | Multi-EQ `0x0c107004` |
| 7 | `0x010800` | DRC `0x0c105310` |

Slot 4 still has ordered port bindings and is not an omitted loop position. The XIP builder stores its null object at `0x0c107b4a`, and the process loop takes its separately [traced CP handoff](cp0-voice-frame-dispatch.md) rather than calling a local method. A nonzero local method result takes the early exit from the list at `0x00207c56`, so the table is not a guarantee of visiting every later position. The normal order puts scene analysis **after** the separate input plugin but **before** local conversion and LEC. Multi-EQ later consumes the shared context fields established by its own checks; list order does not imply that scene analysis refreshed them on every invocation.

## Output copying and signed-16 conversion

After the list, the CP output call at `0x00207d8c → 0x0020e230 → 0x0c107efc` enters the XIP adapter. It walks the registered outputs (`+0xb8` count, `+0xbc` graph descriptors) alongside the caller views at `+0xc0`. Equal source/destination format tags use the local copy helper at `0x0c107fa2`. The separately handled mixed-format path is binary32 `0x0403` to signed-16 `0x0200`. The conversion loop at `0x0c107f50..0x0c107f84` multiplies by binary32 **32767**, adds ½ for a positive scaled sample or subtracts ½ otherwise, truncates to a signed integer, clamps to **[−32768, 32767]**, and writes one halfword per sample. For finite ordinary values the intermediate float operations round separately; the specification here is the sequence of instructions, not a hardware gain or a guarantee of rounding equivalence for every possible input.

Synthetic examples: +0.5 becomes 16,384, −0.5 becomes −16,384, and −1 becomes −32,767. The last result distinguishes the multiplier from 32,768. None is a measured output sample.

## Literal evidence

The only new data span in this pass is `[0x0effac,0x0effb4)`, two words read by the output adapter: binary32 scale `0x46fffe00` and signed lower bound `0xffff8000`. The positive limit is an instruction immediate. The two grounded XIP entries are `0x0c1079ec` and `0x0c107efc`; the CP veneer words, boundary rows and existing method records are witnesses here, not new annotations.

**Reproduce:** `python3 -B analysis/verify_xip_voice_process_order.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_voice_process_order.py) verifies the pinned image, count/base/loop operands, stored order and synthetic sample arithmetic without running firmware.
