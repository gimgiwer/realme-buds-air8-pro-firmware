# Local ring-tone timers: admission, renewal and cancellation

English | [Русский](xip-local-ringtone-timers.ru.md) · [Per-slot timers](stream-lifecycle.md) · [RTX timer queue](rtx-timer-callback-queue.md) · [Tick rate](rtos-threads.md)

The local call-audio path in stock 1.1.0.90 has three `APP_SELF_RING_TONE_PLAY_TIMER` records with numeric suffixes 0–2. They all name the **same callback**, not three different sounds. An eligible start requests local work immediately and schedules a new check after 5,000 ticks. This is not a five-second recording, an observed cadence or evidence of three simultaneous calls.

## One descriptor per slot

The setup loop begins with slot 0 and retrieves its record through `0x0c14e750`. The branch at `0x0c14bfb6` selects slot 0, the comparison with 1 selects slot 1 and the remaining iteration uses the descriptor held in r8. The argument in r2 is the current record in all three calls to `0x0c1accd8`. Each result goes to record offset `+0x144`, distinct from the activity byte at `+0x140`.

| Slot | Record in file | Name in file | Creation call | Handle store |
|---:|---|---|---|---|
| 0 | `0x209c5c` | `0x1a469c` | `0x0c14c04a` | `0x0c14c052` |
| 1 | `0x209c70` | `0x1a45f8` | `0x0c14c0b2` | `0x0c14c0ba` |
| 2 | `0x209c84` | `0x1a4578` | `0x0c14bfde` | `0x0c14bfe6` |

The records are consecutive and the names are not in the same order. Each record contains the odd Thumb entry `0x0c1a0dd5`, a name pointer and three zero words.

## Start and expiry use different tests

The entry at `0x0c1a0e68` requires a non-null record and `(word_at_e8 & 0x00ff00ff) == 1`. In little-endian order this tests byte `+0xe8` equal to 1 and byte `+0xea` equal to 0; the two other bytes are ignored. Failure leaves the existing flag untouched. Success writes 1 to the activity byte, calls `0x0c19fde0`, stops the existing timer request, then asks `0x0c1ad398` for 5,000 ticks. At the [configured tick rate](rtos-threads.md) this is nominally five seconds.

The callback at `0x0c1a0dd4` returns immediately for a null or inactive record. Otherwise it repeats the local request, stop and start sequence **without repeating that two-byte test**. Its scheduling path does not branch on the result of the local request. Whether a tone plays is a separate question.

## Stopping other slots

The helper at `0x0c1a0e00` clears an active current slot before stopping its handle. A nonzero second argument also requests a scan of all three slots, skipping the current index. The test for this scan runs even if the original slot was inactive. For another active slot, the code clears and stops that other record, but passes the **original record's index** to `0x0c19ec9c`. With all active and slot 1 selected, the stop order is 1, 0, 2 and the index argument is 1 each time. This describes the call site only.

## Checked file spans

Three descriptor references, three 20-byte records and three 31-byte names account for **165 bytes**. The descriptor callback and the direct start target supply two walk roots. Four precise calls on the resulting walk end at the [verified terminal veneer](xip-playback-difference-history.md); the cancellation helper is checked separately and is not added as a root.

**Reproduce:** `python3 -B analysis/verify_xip_local_ringtone_timers.py unpacked.bin`. The host checks 65,536 pairs of tested bytes with two patterns in the other positions, and 48 nominal combinations of current slot, activity mask and scan flag. It does not execute the firmware or place a call.
