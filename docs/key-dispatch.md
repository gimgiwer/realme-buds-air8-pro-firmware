# Main MCU: key events and application dispatch

English | [Русский](key-dispatch.ru.md) · [RTX threads](rtos-threads.md) · [Firmware analysis](firmware-analysis.md)

In `1.1.0.90`, the same key mask and event number can select **different callbacks** depending on the registration path. For example, mask `1`, event `8` appears once under an ANC label and twice under a Bluetooth label with two different entry points. The 27 records below contain 25 distinct pairs and 11 callback pointers. They are **not** 27 simultaneous bindings, and their presence does not identify a physical touch gesture on either earbud.

All offsets are in the unpacked file unless marked as virtual addresses (VA) or Thumb pointers. Clear bit 0 of a Thumb pointer and subtract `0x0c018000` to locate these XIP callbacks.

See also: [Runtime event dispatch](runtime-dispatch.md).

See also: [Key debounce: stable states and resets](xip-key-debounce-state.md).

## From a timer to an application callback

1. **Register the receiver.** The helper at `0x0e72cc` accepts indices 0 through 20 and stores a function pointer at VA `0x200f8634 + 4 × index`. Direct callers set slot 0 to `0x0c0fcbd1` at `0x0e4c84`, slot 2 to `0x0c0fc841` at `0x0e4a5a`, and slot 14 to `0x0c0fb401` at `0x0e36a8` and `0x0e387c`. **Slot 0** handles key events. These module indices are separate from key event numbers.
2. **Connect the producer.** At `0x0e4c8e`, the caller loads `0x0c0fcb59` and branches to `0x07e820`. This routine saves the callback at VA `0x200d85fc` and selects one of two timer callbacks. Its diagnostic at `0x07e8d4` names a key debounce timer.
3. **Enqueue.** The producer at `0x0e4b58` returns early if the byte at `0x200f810a` exceeds 3. Otherwise it increments that byte and submits module 0 with payload word `(mask << 8) | event`. The mail helper at `0x0e721c` copies the module at `+0x0c` and five payload words at `+0x14..+0x24`. The descriptor at `0x205fcc` specifies **20 blocks of 48 bytes**. The associated queue carries 4-byte references, not 48-byte payloads (`0x194df6`). The earlier byte counter is a separate producer-side limit.
4. **Dispatch.** At `0x0e71dc`, `app_thread` waits for mail. Status `0x20` leads to a bounds check on the module index. With a non-null handler, `blx r3` at `0x0e7208` passes the address of the payload (`block + 0x14`). The worker then returns the block, including when it skipped an unknown or unregistered module.
5. **Match the key.** Slot 0 at `0x0e4bd0` decrements the pending byte, reconstructs the mask and low event byte, then searches the list at `0x0e4b88`. Both values must match. The call at `0x0e4bfa` passes the reconstructed pair in `r0` by address and the registered argument in `r1`.

## What the timer emits

The normal callback at `0x07e328` uses state at VA `0x200d8600`. The startup callback at `0x07e67c` switches to the normal callback at `0x07e6ae..0x07e6b3`. On the startup path, `0x07e6d4` emits event 17 conditionally and `0x07e6a2` emits 20 if the callback is available. Startup records and the ordinary click counter belong to different paths.

Here `T(n)` means the conversion reached via `0x19df70`. Its target is SRAM Thumb pointer `0x002b7295` (file `0x009144`). For these inputs the short path computes `floor((n × F + 999) / 1000)`, where `F` is read from VA `0x200b96ec`. The constants below are consistent with millisecond inputs. Actual timer frequency, scheduling delays and physical response were not measured.

| Event | Evidence in the normal timer |
| --- | --- |
| 6, 7 | A held state is compared against `T(1500)` at `0x07e4d6`. State 6 can advance to 7 at `T(5000)` (`0x07e49c`). Both checks use the saved time at `+8`; the thresholds are not cumulative. |
| 8–12 | The first click-like sequence resets a counter at `+0x11`. Matching repeats increment it at `0x07e602` and refresh the timestamp. The callback receives `8 + counter` at `0x07e534..0x07e53b`. The sequence is flushed after `T(400)`, when the count exceeds 3, or on a change of mask. Thus 8 is the initial count and 9 the first repeat, not a universal product action. |
| 13 | In states 6/7 a separate counter at `+0x10` is compared with integer `T(500) / T(40)` at `0x07e474..0x07e495`. On equality, it resets and the callback receives 13 at `0x07e63e`. This is a count of callbacks, not a guaranteed 500 ms interval. |

## Registered records

Each 20-byte record consists of a 32-bit mask, an event byte at `+4`, a label pointer at `+8`, a Thumb callback at `+0x0c` and a user argument at `+0x10` (zero in these records). The registration function at `0x0e4c18` updates an existing pair or adds a new record. The pool descriptor at `0x205ea0` gives 20 blocks of 20 bytes.

The loop at `0x0db1ac` clears the list before walking `0x205518..0x2056a8` (end exclusive) in steps of `0x14`. Its two observed callers are `0x0e593a` and `0x0e5a94`. Grouped rows preserve the order of the stored event IDs.

| First record | Mask | Events (decimal) | Firmware label | Thumb pointer | Entry in file |
| ---: | ---: | --- | --- | ---: | ---: |
| `0x205518` | `0x8000` | 2, 4, 6, 8, 9 | `google assistant key` | `0x0c13ebfd` | `0x126bfc` |
| `0x20557c` | `0x0001` | 8 | `bt anc key` | `0x0c0fd30d` | `0x0e530c` |
| `0x205590` | `0x0001` | 6, 7, 9, 10, 11, 12 | `app_ibrt_ui_test_key` | `0x0c0f3105` | `0x0db104` |
| `0x205608` | `0x0002` | 8, 9, 6 | `app_ibrt_service_test_key` | `0x0c0f3101` | `0x0db100` |
| `0x205644` | `0x0004` | 8, 9, 6 | `app_ibrt_service_test_key` | `0x0c0f3101` | `0x0db100` |
| `0x205680` | `0x0008` | 8, 9 | `app_ibrt_service_test_key` | `0x0c0f3101` | `0x0db100` |

- The ANC callback forwards to `0x0e0938`. For state 0 at VA `0x200f6d28` it calls `0x0df9b8` with 2 and sets state 1. For state 1 it calls the same routine with 0 and clears the state. Other values leave this routine without either call.
- The assistant callback forwards to `0x11e718`, which checks the mask again at `0x11e72a`. This does not establish that an assistant service is enabled or reachable on a paired phone.
- All eight service-test records point to the single instruction `bx lr` at `0x0db100`. The adjacent UI handler at `0x0db104` is different: it tests an internal condition and event 7 before selecting one of two routes.

**Other registrations.** The four power-on entries are passed at `0x0e5734..0x0e5746`, another pair at `0x0e5a6a` and `0x0e5a70`, and one stack copy at `0x0e37ea`. The same pair can be replaced, and the 20-entry loop can clear the entire list.

| First record | Mask | Events (decimal) | Firmware label | Thumb pointer | Entry in file |
| ---: | ---: | --- | --- | ---: | ---: |
| `0x205ec0` | `0x0001` | 17 | `power on: normal` | `0x0c0fcff5` | `0x0e4ff4` |
| `0x205ed4` | `0x0001` | 18 | `power on: both scan` | `0x0c0fcfed` | `0x0e4fec` |
| `0x205ee8` | `0x0001` | 19 | `power on: factory mode` | `0x0c0fd119` | `0x0e5118` |
| `0x205efc` | `0x0001` | 20 | `power on: finished` | `0x0c0fcfdd` | `0x0e4fdc` |
| `0x205f38` | `0x0001` | 13 | `ota function key` | `0x0c0fd185` | `0x0e5184` |
| `0x205f4c` | `0x0001` | 8 | `bt function key` | `0x0c0fd00d` | `0x0e500c` |
| `0x205df8` | `0x0001` | 8 | `bt function key` | `0x0c0fb2b5` | `0x0e32b4` |

## Reproduce

```sh
python3 analysis/verify_key_dispatch.py unpacked.bin
```

The [verifier](../analysis/verify_key_dispatch.py) uses Capstone 5 and the adjacent section map. It checks the digest, selected instruction sequences and branches, registration literals, callback addresses, labels, and event pairs. It prints one line per record without running the firmware. It does not infer a runtime registration order or equate this path with the capacitive sensor.
