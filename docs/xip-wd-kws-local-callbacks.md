# ANC-assist WD and KWS: local callbacks

English | [Русский](xip-wd-kws-local-callbacks.ru.md) · [Registered table pairs](init-audio-peripheral-state.md) · [WD event consumer](main-anc-event-consumers.md) · [PCM descriptor and rate dispatch](xip-assist-rate-dispatch.md)

In **1.1.0.90** the `wd` and `kws` table pairs have different local behavior. WD changes setup state and can post a local event without converting its PCM input. KWS can convert one local float lane to signed-16 and pass it to an optional callback. Neither registration is evidence that keyword recognition or a particular wind classifier ran in a listening session.

See also: [Wind module: target and per-step update](xip-wd-guarded-state-step.md).

## Setup and lifecycle slots

The registered pair for WD loads at `0x0c0f7c66` and that for KWS at `0x0c0f7d0a`. The selected first-table callbacks at offset +0 are called at `0x0c0f55e6`; their returned masks are ORed, and the common caller retains the low 20 bits. Both workers get the same checked shared config block via `0x0c0f70e8`. The getter checks size `0x5ec` and its exceptional path calls the known terminal diagnostic at `0x0c0f70fe`.

| Table field | WD | KWS |
| --- | --- | --- |
| First +0, setup mask | `0x0c0f7c04` writes +0x2c=1, +0x260=0, +0x2bc=1 and +0x2f8=0; returns `0x00080002` | `0x0c0f7cf8` writes +0x40=1 and returns 4 |
| First +4, local status | `0x0c0f7bf4` returns 1 without a store | Null |
| Second +4, separate lifecycle call | `0x0c0f7bf8` calls a guarded shared-state helper and then returns 0 | Null |
| Second +0x0c, common summed-result call | Null | Null |
| Second +0x10, nominal rate | `0x0c0f7bec` returns 16,000 | `0x0c0f7cf0` returns 16,000 |
| Second +0x1c, rate-gated callback | `0x0c0f7c28` checks separate ANC event state | `0x0c0f7c94` conditionally converts and forwards PCM |

The first +4 slot is read by `0x0c0f561a`; its return value is ORed if called. The second +4 lifecycle slot is read and called via `0x0c0f5ab0..0x0c0f5ab4`. The WD wrapper on that slot enters `0x0c0f7178`, which forwards to `0x0c0e2530` only if its shared state pointer is present. This is separate from the sum loop at `0x0c0f5654..0x0c0f565a`, which reads second +0x0c and skips both nulls. None of these common call sites turns a return value or mask into a user-facing mode.

## WD event versus KWS PCM bridge

The ordinary rate dispatcher checks the getter at `0x0c0f64da..0x0c0f64e4` before calling second-table +0x1c at `0x0c0f64ec`. In WD's target, the incoming frame pointer is replaced by the `anc` lookup argument. It reads a byte at +0xa4 of the separate ANC state; equality to 1 invokes the local slot-disable request at `0x0c0f7c44`. It does not read or quantize the supplied PCM. The existing [event trace](main-anc-event-consumers.md) describes the mailbox handoff; it is not a direct change to a physical ANC mode.

KWS instead reads two live cells: downstream callback `0x200f6cc4` and scratch pointer `0x200f6cc0`. If either is null it returns 1 at `0x0c0f7ce0` without converting samples or calling the handler. Its registration at `0x0c0f7d20` saves the assist slot index to a **different** cell, `0x200f6cbc`. That registration is not proof that the handler and scratch pointer are populated.

With both pointers present, KWS takes the first pointer in the **third** descriptor group (descriptor +0x10). In the [checked producer layout](xip-assist-rate-dispatch.md), that group is the single logical lane 2, not the pair in the fourth group. N is read from descriptor +0x24. The loop at `0x0c0f7cb6..0x0c0f7cd4` reads N consecutive binary32 words, multiplies by binary32 **2⁻⁸**, truncates toward zero to a signed integer, saturates to signed 16 bits and writes N contiguous halfwords to scratch. The call at `0x0c0f7cda` passes the scratch pointer and byte count **2N** to the installed handler; the adapter then returns 0, not the handler's result.

For example, the synthetic input [512.0, −511.0, 0.0] converts to [2, −1, 0] and supplies six bytes. This is local sample-format arithmetic. It does not say who supplies the optional callback, what it does with those bytes, or which device microphone the logical lane represents.

## Literal evidence

These half-open file ranges cover **64 bytes**. Only observed table slots are classified; the gaps are not assigned to a table or given semantics here.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0dfc24,0x0dfc28)` | WD returned setup mask. |
| `[0x0dfce4,0x0dfcf0)` | KWS handler and scratch cell addresses and binary32 2⁻⁸ scale. |
| `[0x20592c,0x205934)` | WD first-table +0 and +4. |
| `[0x20593c,0x205940)`, `[0x205944,0x20594c)`, `[0x205954,0x205958)` | WD second-table +4, +0x0c/+0x10 and +0x1c. |
| `[0x20595c,0x205960)`, `[0x205964,0x20596c)`, `[0x205974,0x205978)` | KWS second-table +4, +0x0c/+0x10 and +0x1c. |
| `[0x205978,0x205980)` | KWS first-table +0 and +4. |

**Reproduce:** `python3 -B analysis/verify_xip_wd_kws_local_callbacks.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_wd_kws_local_callbacks.py) verifies the pinned image and ordinary static branches and exercises the local conversion arithmetic without running firmware or accessing hardware.
