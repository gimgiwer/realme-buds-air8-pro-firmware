# Internal ANC mailbox: five dispatch cases

English | [Русский](xip-anc-mailbox-dispatch.ru.md) · [Thread setup](rtx-thread-descriptor-index.md) · [Other local mailboxes](runtime-dispatch.md) · [Gain banks](xip-anc-gain-banks.md) · [Slot resets](xip-anc-fade-and-slot-reset.md)

Stock 1.1.0.90 gives the `app_anc` thread its own mailbox. A pool supplies **20 blocks of 16 bytes**. The queue holds **four-byte references**, not copies of those blocks. The five local cases below are internal work categories. They are not five ANC modes.

See also: [ANC: which row changes use both ramps?](xip-anc-mode-transition-matrix.md).

## From setup to the worker

The constructor at `0x0c0f8c1e` selects the thread record with entry `0x0c0f8739` (Thumb). The subsequent call at `0x0c0f8c2c` passes descriptor `0x2c21da14` to `0x0c1acddc`. Its first three words are 20, 16 and the handle-pair address `0x200f6d48`. Two 24-byte attribute records follow. The pool attributes are zero; the queue attributes start with a pointer to `anc_mailbox`. On ordinary success the returned handle-pair pointer is stored at `0x200f6d14`. The two objects have separate storage and bookkeeping. The 320 bytes of nominal block contents alone are not the total footprint.

The worker starts at `0x0c0f8738` and uses the same pointer slot. It calls `0x0c1ace84` with the wait value `0xffffffff`. Only the wrapper's success status `0x20` takes the dispatch path. The first two words of the returned block supply a tag and a value V. The local table branch at `0x0c0f876c` uses the full tag after an unsigned comparison with 4.

## The five destinations

| Tag | Entry | Normal action |
| ---: | --- | --- |
| 0 | `0x0c0f87b6` | Read the saved byte at `0x200f6d41`, call `0x0c0f8468` with that byte and the low byte of V, then save the low byte of the result back to the same location. |
| 1 | `0x0c0f87c6` | Compare the full V to the byte at `0x200f6d42`. If equal, skip the update. Otherwise pass V to `0x0c0f7fd8`, then repeat the same read, call and store as tag 0. |
| 2 | `0x0c0f87a0` | Pass bank **0**, the low byte of V and the two binary32 words at block `+0x08` and `+0x0c` to `0x0c0f8fbc`. The ramp uses bank 1 instead. |
| 3 | `0x0c0f8776` | Pass V to `0x0c0f8004`, then continue through the tag 4 suffix. |
| 4 | `0x0c0f877c` | Pass only the low byte of V to `0x0c0f78d4`. |

Two details affect reconstruction. Tag 1 compares before narrowing V. Tag 3 and tag 4 share an actual instruction sequence, not just a similar call. For tag 0 or the update path of tag 1, the common helper contains the [mode-row comparisons and gain changes](xip-anc-mode-records.md), including two calls to the upward ramp. This does not imply that either call always runs.

The normal return path calls `0x0c1acec8` to release the block through the pool handle. Only a zero result decrements the byte at `0x200f6d18`. No physical interpretation is assigned to that byte. The static analysis establishes neither a measured update rate nor a live mode selection.

## Checked file spans

The table occupies five bytes at `[0x0e0770,0x0e0775)`: 35, 43, 24, 3 and 6. Multiply each byte by two and add it to `0x0c0f8770`. The following alignment byte is excluded. The two directly referenced literal pools are `[0x0e0718,0x0e0738)` and `[0x0e07e4,0x0e07f4)`. The NUL-terminated name, descriptor prefix and two attribute records occupy `[0x205a08,0x205a14)`, `[0x205a14,0x205a20)`, `[0x205a20,0x205a38)` and `[0x205a38,0x205a50)`. Total: **125 data bytes**.

The code map follows only the five verified destinations at this table and terminates the walk at 14 specific calls to an already verified non-returning veneer. The additional reachable bytes are instruction candidates, not a count of fully understood functions.

**Reproduce:** `python3 -B analysis/verify_xip_anc_mailbox_dispatch.py unpacked.bin`. The checker reads the unpacked image without executing it.
