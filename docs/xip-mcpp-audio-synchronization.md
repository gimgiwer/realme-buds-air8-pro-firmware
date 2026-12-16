# MCPP audio setup: five application mutex slots and a separate client

English | [Русский](xip-mcpp-audio-synchronization.ru.md) · [Local ANC capture](xip-anc-local-capture-setup.md) · [Audioflinger records](xip-audioflinger-records.md) · [Semaphore wrapper](xip-peripheral-data.md)

The local setup in stock 1.1.0.90 distinguishes **five application mutex handles**, **one client mutex**, and a separate pair consisting of **one semaphore and one command mutex**. Seven mutex destinations use only three attribute records. A shared record does not imply a shared handle, and this is not a count of active audio users.

## Two setup paths

Calls at `0x0c0fd7b6` and `0x0c0fd97a` reach the same entry, `0x0c110480`. It calls the five-slot loop at `0x0c110444` before tail-branching to the client setup at `0x0c10fa98`. Each slot keeps a nonzero handle and requests creation only for zero. The loop post-increments its cursor by four bytes on the read, so its subsequent store at cursor minus four updates the slot just tested.

The separate call at `0x0c10fba4` reaches `0x0c11021c`. When the first slot is empty its zero value also provides the initial count argument to `0x0c1accf0`. That wrapper places the attribute pointer in the third argument and supplies 65,535 as the maximum count. The second slot is a mutex. The following store at `0x20103a08` is separate from both handle slots. The analysis stops at local registration.

| Attribute record, file offset | Name | Handle address | Creation order on the corresponding empty path |
|---|---|---|---|
| `0x207564` | APP_MCPP_MUTEX | `0x20103a0c` through `0x20103a1c`, stride 4 | 1–5 |
| `0x207534` | MCPP_CLIENT_MUTEX | `0x201039c8` | 6 |
| `0x207554` | No name pointer | `0x20103a04` | 1, semaphore path |
| `0x207544` | MCPP_CMD_MUTEX | `0x20103a00` | 2, semaphore path |

The three mutex records contain a name pointer, 11, 0 and 0. Their direct constructor at `0x0c1acae0` is also the non-null branch target of `0x0c1acce8`. The semaphore record is 16 zero bytes. It is not inferred padding: a separate literal supplies this exact address to the creation wrapper.

## Which handle belongs to capture user 2?

At `0x0c110490`, the local open path indexes the handle array by four bytes and the audio record array by 112 bytes. For [capture user 2](xip-anc-local-capture-setup.md), these are **the handle at `0x20103a14`** and **the record at `0x20103b00`**. The first audio record starts at `0x20103a20`, just after the five handle slots. Neither this arithmetic nor the name identifies a physical microphone.

## Checked file spans

Three literal pools at `[0x0f7ab8,0x0f7ac8)`, `[0x0f8260,0x0f8284)` and `[0x0f8470,0x0f8480)` occupy 68 bytes. Four records occupy 64 bytes, and the three NUL-terminated names at `0x1a29a8`, `0x1a29f8` and `0x1a2a08` occupy 48 more: **180 bytes** in all. The calls at `0x0c10fab2` and `0x0c11046c` end in the [checked terminal veneer](xip-playback-difference-history.md). Stopping fall-through at these specific sites removes 22 spurious instruction-candidate bytes, of which 20 overlap those literal pools. The other two are not added as data.

**Reproduce:** `python3 -B analysis/verify_xip_mcpp_audio_synchronization.py unpacked.bin`. The host checks 64 initial occupancy patterns for the first path and four for the second, assuming successful creation where requested. It neither runs the firmware nor observes live mutex ownership.
