# CP0 voice modules: construction, arena records and callback binding

English | [Русский](cp0-voice-module-construction.ru.md) · [Existing callback entries](cp0-code.md) · [Nominal module dispatch](cp0-voice-frame-dispatch.md) · [Logical route rows](cp0-voice-route-rows.md)

Stock **1.1.0.90** slot 0 constructs separate beamformer and noise-suppression objects. This pass links their local arena records, callback pointers and ordinary successful allocation requests. It does not interpret configuration contents, touch the opaque model, or claim a measured memory budget or active voice route.

See also: [CP0 postfilter: 16 workspace requests](cp0-postfilter-workspace-layout.md).

## Local arena record and the no-op final call

Both constructors call CP veneer `0x0020e1c0`, whose Thumb word **`0x0c106b81`** resolves to `0x0c106b80`. This helper populates a caller-supplied **28-byte arena record**. At offsets `+0,+4` it writes the supplied name/tag pointer and a parent pointer; at `+8,+0xc` it copies the same source bookkeeping word twice. It writes the parent's bookkeeping word at `+0x10`, clears `+0x14` and copies the source `+0x18` word to `+0x18`. The tag is only a pointer into already classified strings; it is not a callback. Neither helper inspection nor the checker needs those string contents.

The successful beamformer path calls CP veneer `0x0020e140` for its stack record. The successful noise-suppression path calls it for each of its two stack records. Its Thumb word **`0x0c106c55`** resolves to a single `BX LR` at `0x0c106c54`, so these calls do **not** release or commit the arrays. The already mapped allocation veneers stay separate.

## Two ordinary object layouts

**Beamformer.** Constructor `0x00205670` builds the arena record at `sp+4` using tag `0x2001e082`. It requests **24 bytes** aligned to 8, stores callback table `0x2001e0cc` at object +`0x00`, and retains the caller's context pointer at +`0x04`. It then stores three separate child pointers in order: the control worker at +`0x0c`, the 104-bin ANF at +`0x10`, and the 160-bin worker at +`0x14`. The calls are `0x00205698`, `0x002056a4` and `0x002056b0`. The later direct **100-byte** request at `0x002056be` goes to +`0x08`, distinct from those children. These two direct requests account for 124 bytes, excluding all child allocations.

**Noise suppression.** Constructor `0x002070c4` takes **N** from the caller's halfword +`0x4c` and builds its first arena record at `sp+0` using tag `0x2001e3f0`. It requests **336 bytes** aligned to 8 for the parent object, installs callback table `0x2001e410` at +`0x00` and stores the caller's context at +`0x04`. Then six 8-aligned requests use the same local arena record:

| Destination field | Bytes requested | Allocation call |
| --- | ---: | --- |
| `+0x120` | 8×N | `0x002070f6` |
| `+0x124` | 4×N | `0x00207108` |
| `+0x128` | 4×N | `0x00207116` |
| `+0x12c` | 8×N | `0x00207124` |
| `+0x13c` | 8×N | `0x00207132` |
| `+0x140` | 8×N | `0x00207140` |

The six requests sum to **40×N** bytes, not a byte count for one processed frame. The first four child pointers are then saved at +`0xd8`, +`0xe4`, +`0xe8`, +`0xf0`. A second arena record at `sp+0x1c` is constructed from the first with the distinct tag `0x2001e3fc`; the call at `0x0020719e` uses that record and saves its result at +`0xdc`. The nominal finish calls at `0x002071ac` and `0x002071b2` are the no-op veneer above. Neither total includes allocations inside those child calls.

The two stored callback tables were already decoded; this pass verifies their literal bindings in the constructors. In the linked configuration wrappers, `0x00205728` and `0x00207224` directly read separate copies of the fixed return word `0x80000010`. This is a local wrapper return, not a status asserted for ordinary processing or a result from a device.

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x02280c,0x022818)` | Beamformer arena tag, callback table pointer and existing diagnostic pointer (`0x2001e08e`). |
| `[0x022854,0x022858)` | Linked beamformer configuration's fixed return word. |
| `[0x0242e0,0x0242ec)` | Two noise-suppression arena tags and its callback table pointer. |
| `[0x024350,0x024354)` | Linked noise-suppression configuration's fixed return word. |
| `[0x02b274,0x02b278)` | Thumb destination for the no-op final call. |
| `[0x02b2f4,0x02b2f8)` | Thumb destination for the local arena-record builder. |

This adds **40 typed bytes** without adding walker roots. Only the directly read literals are added, not the existing target tables or strings. The [read-only checker](../analysis/verify_cp0_voice_module_construction.py) pins the stock image and witnesses the allocation sizes and bindings.

```sh
python3 analysis/verify_cp0_voice_module_construction.py unpacked.bin
```
