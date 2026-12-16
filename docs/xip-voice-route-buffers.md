# Main XIP: voice route keys and shared sample buffers

English | [Русский](xip-voice-route-buffers.ru.md) · [Module registry](voice-module-registry.md) · [CP0 companion routes](cp0-voice-route-rows.md)

Firmware **1.1.0.90** stores **43 ten-byte rows** under eight XIP voice module records: **24 inputs and 19 outputs**. These rows mention **24 distinct (stream, domain) keys**. They are port descriptors, not 43 allocated buffers or evidence of 43 sequential processing steps.

See also: [Voice graph boundary keys](xip-voice-graph-interface.md).

## Stored rows in order

Each row has five little-endian halfwords `(tag, stream, domain, format, group)` at offsets `+0`, `+2`, `+4`, `+6`, `+8`. The direction counter at `0x0c10771e..0x0c10773c` reads only the low byte of `tag`; the whole stored halfword is 0 for input or 1 for output in these rows. Within each record, input rows precede output rows. In the table, every input has group 0; an ordered group list on the right pairs one-to-one with the listed outputs. The notation `domain / format` applies to every stream in the corresponding list.

| Module ID | Row head (file) | Input streams; domain / format | Output streams; domain / format; groups |
| --- | --- | --- | --- |
| `0x010800` DRC | `0x206f08` | `0x2000`; 0 / `0x0403` | `0x1400`; 0 / `0x0403`; 1 |
| `0x010b00` Multi-EQ | `0x206f1c` | `0x2309`; 0 / `0x0403` | `0x2000`; 0 / `0x0403`; 2 |
| `0x010010` synthesis | `0x206f30` | `0x1101`; 1 / `0x0804` | `0x2309`; 0 / `0x0403`; 1 |
| `0x000100` placeholder | `0x206f44` | `0x0400, 0x0402, 0x0403, 0x0406, 0x040f`; 1 / `0x0804` | `0x1101`; 1 / `0x0804`; 0 |
| `0x020000` LEC | `0x206f80` | `0x0002, 0x0000, 0x0101, 0x0001, 0x0200`; 1 / `0x0804` | `0x0403, 0x0400, 0x0406, 0x0402, 0x040f`; 1 / `0x0804`; 3, 1, 4, 2, 6 |
| `0x010000` analysis | `0x206fe4` | `0x2300, 0x2302, 0x2304, 0x2306, 0x2308`; 0 / `0x0403` | `0x0000, 0x0001, 0x0002, 0x0101, 0x0200`; 1 / `0x0804`; 1, 2, 3, 4, 5 |
| `0x000300` format conversion | `0x207048` | `0x0000, 0x0001, 0x0002, 0x0101, 0x0200`; 0 / `0x0200` | `0x2300, 0x2302, 0x2304, 0x2306, 0x2308`; 0 / `0x0403`; 1, 2, 3, 4, 5 |
| `0x010c00` scene analysis | `0x2070ac` | `0x0000`; 0 / `0x0200` | None |

A numeric value can mean different things in different columns: stream `0x0200` is neither a module ID nor a format declaration. Streams with identical numbers in domains 0 and 1 are distinct keys. The five input keys without an XIP output row in this table are streams `0x0000, 0x0001, 0x0002, 0x0101, 0x0200` in domain 0. Scene analysis reads the first of them and declares no output sample port here. This does not assign physical microphone or reference identities.

## How setup matches ports

`0x0c1076dc` counts both directions, interns the supplied entry routes first (`0x0c1077a8`), then interns the output portion of each module record starting at `10 × input_count` (`0x0c1077fe..0x0c107848`). The helper `0x0c107610` receives a pointer to row `+2`. It compares exactly **stream and domain** at `0x0c107622..0x0c10764c`. If the key exists, it returns the first matching descriptor **without replacing** its format, length or group. Otherwise it copies six bytes (stream, domain, format) and saves the supplied length and group. Both the module's port vector (`0x0c107ae0..0x0c107b18`) and the requested graph output lookup (`0x0c1078b0..0x0c1078e2`) compare the same pair. Neither direction nor format nor group participates in equality. That does not make different sample formats interchangeable.

The placeholder record for `0x000100` has a null table pointer. The test `(module_id >> 4) == 0x10` takes the no-constructor route at `0x0c107a8c`; `0x0c107b4a` saves a null object pointer but continues building the port vector. Its five spectral inputs match the LEC outputs by key. Its output, `(0x1101, 1)`, is the synthesis module's input key. The XIP output row at `0x206f76` and the [CP interface output row](cp0-voice-route-rows.md) at `0x206e12` agree in direction, stream, domain and format; their groups are **0 and 4** in the respective local layouts. The matching port descriptions are not a claim that the placeholder executes a DSP algorithm, that one pointer is shared across processors, or that the rows specify scheduling.

Past synthesis, the XIP key `(0x2309, 0)` connects to Multi-EQ, then `(0x2000, 0)` connects its output to DRC. DRC supplies `(0x1400, 0)`. This is a dependency visible in static descriptors; code or mode gates can still determine which path runs in a call.

## Backing storage is assigned after matching

Setup selects the ordinary sample count for domain 0 and the bin count for domain 1 (`0x0c107832..0x0c10783a`). For the checked 16 kHz setup it can use 240 samples and 257 bins: the sample count is copied to context `+0x4c` and the low halfword of the literal `0x02000101` is written at `+0x50`. The 8 kHz branch uses a different bin count of 129. The width used for allocation is **format >> 8** (2, 4 or 8 bytes in these rows), not the low-byte format subtype.

At `0x0c107932..0x0c107956` a group-0 key gets individual backing storage. The group branch computes `length × width` and retains the **largest**, not the sum, for each nonzero group in an eight-byte bucket. It allocates one block per bucket with a nonzero size at `0x0c10796c..0x0c107980`, and `0x0c107998..0x0c1079a8` installs that same data pointer in every descriptor with the corresponding group. Distinct keys therefore keep separate metadata even when their sample storage overlaps. This is not a claim about simultaneous buffer lifetimes.

Considering the **19 output keys in this table alone**, with the synthetic 240/257 lengths, the group-0 output `(0x1101, 1)` needs 2,056 bytes and each of groups 1 through 6 has a maximum of 2,056 bytes. Each group contains at least one 257-by-8 domain-1 output, which is larger than a 240-by-4 domain-0 output. These seven blocks model the output rows only; graph entry buffers, descriptors and allocator overhead are not included. No allocation or DSP callback was run to obtain these counts.

## Half-open byte evidence

The eight nonoverlapping ranges cover all **430 bytes** of the rows: `[0x206f08,0x206f1c)`, `[0x206f1c,0x206f30)`, `[0x206f30,0x206f44)`, `[0x206f44,0x206f80)`, `[0x206f80,0x206fe4)`, `[0x206fe4,0x207048)`, `[0x207048,0x2070ac)`, `[0x2070ac,0x2070b6)`. Existing module records and the CP comparison row are witnesses only. No new code roots are needed.

**Reproduce:** `python3 -B analysis/verify_xip_voice_route_buffers.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_voice_route_buffers.py) pins the stock image, all 43 tuples, static operands and bounded synthetic allocation arithmetic. It does not execute firmware.
