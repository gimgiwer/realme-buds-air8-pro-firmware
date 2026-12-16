# Call codec workspaces: mSBC and CVSD

English | [Русский](xip-call-codec-workspaces.ru.md) · [Call paths](call-audio.md) · [mSBC setup](upper-ram-voice-init.md) · [Shared PCM concealment](cp0-tail.md)

In stock 1.1.0.90, five direct mSBC setup requests total **10,295 bytes**. The first CVSD request is **240 bytes**. Both paths also construct a shared type of PCM concealment object. These are byte requests from the named functions, not peak memory use. They exclude allocator overhead, the surrounding audio streams and any nested work not listed here.

See also: [Call PCM: paired 8 kHz sample-rate converters](xip-call-plc-resampler-pair.md).

## Selection and lifetime

Selector 2 loads the mSBC row at file `0x2060b0`; selector 1 loads the CVSD row at `0x2060c4`. Each row contains four Thumb pointers. The init call at `0x0c0fffda` uses row offset 0; the close call at `0x0c100128` uses +4. The selected row is stored at `0x200fe300` before init and cleared **after** close. These four method entries, not the nearby bytes or the encode and decode routines, are the new roots.

The helper at `0x0c1a33d0` multiplies its first two arguments, allocates that many bytes and requests a zero fill on success. In the table, a slot is the RAM location that receives a pointer, not the address of the allocation itself.

| mSBC call | Argument product | Bytes | Slot | Release call |
| --- | ---: | ---: | --- | --- |
| `0x0c100882` | 181 × 1 | 181 | `0x200ff52c` | `0x0c100964` |
| `0x0c100898` | 1 × 2176 | 2176 | `0x200ff534` | `0x0c10096c` |
| `0x0c1008aa` | 1 × 5376 | 5376 | `0x200ff530` | `0x0c100974` |
| `0x0c1008f0` | 1 × 2176 | 2176 | `0x200ff540` | `0x0c10097c` |
| `0x0c100904` | 193 × 2 | 386 | `0x200ff544` | `0x0c100984` |

The five releases use the same slot order as allocation, **not** reverse order. Both 2176-byte blocks go through the same initializer, at `0x0c1008cc` and `0x0c1008fc`. The 5376-byte block instead goes through the reset and setting calls at `0x0c1008d2` and `0x0c1008de`. The final request is 386 bytes, not 193. None of these sizes is the PCM sample count.

A separate fixed area begins at `0x200ff550`. At `0x0c100558` the local initializer writes 255 at offset 0, zeros offsets 1 through 120, clears a halfword at 121 and zeros 40 bytes beginning at 124. Within the first 164 bytes that leaves offset 123 untouched **by this initializer**. The matching call at `0x0c100954` goes to the immediate return at `0x0c10086c`. This area is not a sixth heap request.

## What the rates add

CVSD requests 240 bytes at `0x0c100e08`, saves the result through `0x200ff5f4`, then explicitly fills the space with byte `0x55` at `0x0c100e14`. This replaces the zero fill. The initialization pattern alone does not establish what is played.

Both setups call `0x0c0e1130`. It requests 1816 bytes, saves the rate in the first word and passes the object plus 16 to the core initializer. The mSBC slot for that object is `0x200ff54c`; the CVSD slot is `0x200ff5f8`. The 8000 branch alone requests an additional 240 bytes and calls the [converter constructor](ram2-utilities.md) twice with (60,16,0) and (120,16,4). The close helper at `0x0c0e1184` uses the saved rate. It releases that extra buffer and the two converters on the 8000 branch, then releases the common object. Each codec performs this shared cleanup before releasing its own buffers.

| Nominal path | Listed direct requests, excluding converter objects and their internal work | Subtotal |
| --- | ---: | ---: |
| mSBC, 16000 | 10295 + 1816 | 12111 bytes |
| CVSD, 8000 | 240 + 1816 + 240 | 2296 bytes |

The two 240-byte requests in the CVSD row are **different allocations**. These subtotals are not complete heap budgets or measured savings.

## Checked file spans

The [checker](../analysis/verify_xip_call_codec_workspaces.py) verifies the method rows, allocation operands, pointer slots, initialization and cleanup sequences. Its 176 bytes consist of 36 directly addressed literal words and eight method pointers:

- Selection and close: `[0x0e80c0,0x0e80c4)`, `[0x0e80f0,0x0e80fc)`, `[0x0e8100,0x0e8104)`, `[0x0e817c,0x0e8184)`.
- Local state: `[0x0e858c,0x0e8598)`, `[0x0e8928,0x0e8950)`, `[0x0e898c,0x0e89a8)`, `[0x0e8e2c,0x0e8e34)`, `[0x0e8e4c,0x0e8e54)`.
- Five veneer destinations: `[0x19d8ac,0x19d8b0)`, `[0x19de5c,0x19de60)`, `[0x19df3c,0x19df40)`, `[0x19e3ec,0x19e3f0)`, `[0x19e60c,0x19e610)`.
- Method rows: `[0x2060b0,0x2060c0)` and `[0x2060c4,0x2060d4)`. The four bytes between them are not assigned here.

**Reproduce:** `python3 -B analysis/verify_xip_call_codec_workspaces.py unpacked.bin`. Neither the firmware nor a device is run.
