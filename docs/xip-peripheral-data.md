# Main XIP: sensor-bridge resource descriptors

[Русский](xip-peripheral-data.ru.md) · [RTOS threads](rtos-threads.md) · [Sensor result routing](sensor-results.md) · [Byte evidence](byte-evidence.md)

In **1.1.0.90** the MCU's sensor bridge has a byte ring for receive traffic, a separate transmit heap, and a small transmit mailbox. The data below configures local RTOS objects. It does not describe the transport format or how to send external commands.

The assigned range `0x0d4ce2..0x0d9f58` receives **no** new annotations. The nearest ordinary resource initialization checked in this pass is instead at XIP `0x0c0f4e38`. Seven exact ranges outside the assigned gap account for **312 bytes**, of which 72 are the local literal pool and 240 are the referenced strings and descriptors. File offsets refer to the unpacked image and ranges are half-open.

See also: [XIP peripheral literals](xip-peripheral-literals.md).

## What the MCU allocates

- **Receive:** Setup at `0x0c0f4e72..0x0c0f4e86` clears 2,048 bytes at `0x200e09c0` and passes that buffer, capacity 2,048 and state `0x200e11cc` to the ring initializer. The veneer at `0x0c1b6320` leads to `0x0035e39c` (file `0x01bf24`). Capacity is stored at state +8, and the buffer pointer at +0x10. The backing range is `0x200e09c0..0x200e11c0`; that range does not determine the maximum size of one usable transfer.
- **Transmit heap:** Call `0x0c0f4e9e` passes `0x200e11e8` and size 2,048 to the heap initializer via `0x0c1b5c90` → `0x002bafbc` (file `0x00ca44`). It stores the returned handle at `0x200e11e4`. The heap initializer subtracts `0x2c` from the aligned reservation at `0x002baffe` and writes the result at `0x002bb006`: **2,004 bytes** of initial space accounting for this reservation. That is not a frame size or a measured maximum allocation.
- **Transmit mailbox:** Call `0x0c0f4ede` passes descriptor `0x2c21d704` to wrapper `0x0c1acddc`. The first two words supply an **8 × 8-byte block pool** at `0x0c1acdee`. The wrapper reloads the same count and uses element size **4** for a separate queue at `0x0c1acdfc`; it stores both returned handles in the pair at `0x200e19e8`. The kernel's queue allocator at `0x0c1ad71c` aligns the 4-byte element, adds 12 bytes of per-slot overhead at `0x0c1ad732`, and multiplies by eight at `0x0c1ad748`, requesting **128 bytes** for queue slot storage. This amount excludes the queue control block and the separate pool. The TX worker takes the queued word as a pointer at `0x0c0f47c4..0x0c0f47c6`; the queue element itself is not a bridge payload buffer.
- **Coordination objects:** Two calls at `0x0c0f4e3e` and `0x0c0f4e4c` go through `0x0c1accf0` to create two semaphores with initial count 0 and maximum count 65,535. Neither number is the mailbox depth. Call `0x0c0f4ec0` creates the TX mutex from a distinct attribute record.

## Exact file ranges

| File range | What identifies the span |
| --- | --- |
| `0x0dcee8..0x0dcf30` | Eighteen 32-bit literals referenced by the resource initializer: RAM state pointers, both semaphore attribute pointers, the mutex and mailbox descriptor pointers, and both thread descriptor pointers. |
| `0x2056bc..0x2056d5` | NUL-terminated `app_core_bridge_tx_mutex`; referenced from the mutex attribute record. |
| `0x2056d8..0x2056f3` | NUL-terminated `app_core_bridge_tx_mailbox`; referenced from the queue attribute subrecord. |
| `0x2056f4..0x205704` | 16-byte mutex attributes: a name pointer, attribute bits `0x0b`, and no explicit memory pointer or size. |
| `0x205704..0x205740` | 60-byte mail descriptor: 12-byte geometry/handle header, then 24-byte pool and queue attributes. The wrapper passes the two attribute starts at offsets +0x0c and +0x24. |
| `0x205740..0x205790` | Two 40-byte thread wrapper descriptors. The word at each start is its Thumb entry; the wrapper at `0x0c1acc3c` passes the attributes starting after it. The two thread roles and their stack sizes are already described in the [thread audit](rtos-threads.md). |
| `0x205790..0x2057b0` | Two separate 16-byte, zero-filled semaphore attribute records directly addressed by the calls above. The zero words are attributes, not the only evidence for the initial token count. |

**Check:** `python3 analysis/verify_xip_peripheral_data.py unpacked.bin`. It validates the sample hash, layout, fixed setup instructions, SRAM targets, and non-overlapping ranges. It does not execute the target or assign meanings to the excluded span.
