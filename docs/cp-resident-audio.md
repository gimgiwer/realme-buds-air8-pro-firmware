# Resident CP dispatch for A2DP audio

[Русский](cp-resident-audio.ru.md) · [Overlay callbacks and frame queues](cp-audio.md) · [PCM handoff](codec-pcm.md)

In **1.1.0.90**, encoded frames and decoded PCM use shared frame queues. A separate path sends a **one-byte work notification** to the coprocessor (CP). The notification contains neither encoded audio nor a PCM length. All code addresses below are execution aliases; file offsets refer to the **unpacked** image.

See also: [CP model data boundaries](cp-model-map.md).

See also: [RAM1 nominal utility entries](ram1-utilities.md).

See also: [Resident CP audio literals and initialization](cp-resident-data.md).

## How the host asks for work

The four codec overlays call the same resident helpers. Addresses in this table are **slot-relative execution aliases**: select the slot first.

| Slot / codec | Add input | Peek output | Release output | Request queue reset |
| --- | --- | --- | --- | --- |
| 1 / SBC | `0x00200d34` | `0x00200d5a` | `0x00200d82` | `0x00200f06` |
| 4 / AAC | `0x00200e42` | `0x00200de6` | `0x00200e14` | `0x00200f4c` |
| 6 / LHDC | `0x00208f76` | `0x00208f98` | `0x00208fc8` | `0x002090f6` |
| 8 / LHDC v5 | `0x00200e8a` | `0x00200eac` | `0x00200edc` | `0x0020100a` |

These are representative calls, not every call site. Adding input (`0x002c3ea8`) publishes the producer index at `0x002c3f66` without sending a notification. In the normal output path, a **peek** in state 0 or 1 notifies at `0x002c407a`; a peek in state 2 or 3 returns without notifying. **Release** in state 2 or 3 clears the slot and advances the reader before notifying at `0x002c40ee`. Both calls pass event **0** to `0x002b2a08`.

## From a byte to the decoder

1. **Register the job.** At `0x0c1038d2` the overlay registration passes task 0 and descriptor `0x200c5f60`. Its initial words at file offset `0x179e8` are `[0, 0x002008c1, 0, 0, 0x00200841]`. The registrar (`0x002b28a0`) stores the four callback fields in a table of 20-byte records at `0x200de140`. Its worker callback at record +4 is therefore `0x002008c0`. This task index is not an overlay slot or an RTX thread ID.
2. **Notify through channel 0.** The helper at `0x002b2a08` checks the CP online byte `0x200de13c`. When no notification is outstanding it stores one byte at `0x200102e5` and submits it via `0x002b7860` → `0x0c09545c`. If another notification is outstanding it appends the event to the pending list; completion handler `0x00200630` submits the next byte if one remains.
3. **Mark pending work.** Channel 0 is initialized at `0x002b2866` with receive callback `0x002005f0`. It derives the task and event indices from the high and low nibbles of the notification. For A2DP's value 0 it sets the marker at `0x200102cb` and the common pending byte at `0x200102ca`. The CP loop at `0x00200754` snapshots and clears an 18-byte marker map from `0x200102cb`. For marked entries it loads the task's +4 callback at `0x002007c0` and calls it at `0x002007c8`; with no pending work it reaches `WFI` at `0x0020081e`.
4. **Decode if initialized.** The task callback checks the separate audio-ready byte `0x20101640`; buffer setup raises it only after initializing the queues (`0x002c3e6c..0x002c3e74`). It calls the selected overlay decoder pointer at `0x2010163c` via `0x002008da`. A zero return loops back to the decoder, and a nonzero return ends that loop. A pending marker and a frame count are not equivalent, so this path does not imply one notification per decoded frame.

## Reset is a deferred queue operation

All four overlays can call `0x002c4034`, which sets `0x200102fc` and requests the same event 0. It does **not** reset the queues synchronously. While this flag is set, adding input and peeking output return −1, and releasing output returns without advancing. On the CP, a queue input peek returns −1 at `0x00200934`. The task callback checks the reset flag after leaving the decoder loop (or if no decoder is installed) and calls `0x00200850` at `0x002008e8`. That routine reinitializes the queue indices and clears the reset flag at `0x00200880`. Mode 2 restores the initial output slot states `[0, 3, 3]`. This is a queue reset, not a second codec initialization or a hardware restart.

**Check:** `python3 analysis/verify_cp_resident_audio.py unpacked.bin` (Capstone 5). It checks the static call sites, descriptor, one-byte handoff, dispatch and reset. No device timing or audio output was measured.
