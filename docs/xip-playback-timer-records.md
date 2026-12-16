# Main XIP: two independent local playback timers

[Русский](xip-playback-timer-records.ru.md) · [Playback timing flag](multipoint.md#what-the-timer-changes) · [Prompt queue](prompt-queue.md#the-thread-and-its-timers) · [Adjacent playback EQ reference block](xip-playback-eq-reference-preset.md)

Stock 1.1.0.90 distinguishes a short playback timing flag from the prompt queue's protection timer. They have separate records, handle slots and expiry callbacks. The static start arguments below are timer ticks, not measured playback durations or proof that a timer starts.

## What follows the EQ reference block

The 652-byte EQ reference record ends at file offset `0x20bd30`. The next **20 bytes**, ending at `0x20bd44`, are a timer record, not another EQ row. Its first two little-endian words are the odd Thumb entry `0x0c1a785d` and the existing name pointer `0x2c1bd8e4` for `APP_MULTIPOINT_TIMER`. Three zero words follow. The setup call at `0x0c1a982c` passes that record to `0x0c1accd8`, which reads the entry and advances its attributes pointer by four bytes at `0x0c1accdc`.

The setup branch at `0x0c1a9810` reads the handle at `0x2013bf80`. If zero, it requests a one-shot timer and saves the returned handle at `0x0c1a9830`. Both creation and reuse continue to the same local update: set byte `0x2013bf98` to 1 at `0x0c1a981e` and request **1,500 ticks** at `0x0c1a9820`. The flag store precedes the timer start call. The expiry entry `0x0c1a785c` only stores zero to that byte and returns; the separate getter `0x0c1a9d48` returns the byte to the [timing calculation](multipoint.md#what-the-timer-changes), for example at `0x0c104af8`. Neither leaf selects an audio route.

## Precisely when the local prompt protector rearms

The ordinary dispatcher uses the already documented protector record at `0x2c24c99c`. After selecting a queued request, `0x0c1aae8a` marks the local worker busy and `0x0c1aae8c` copies the selected sound word into `0x2013c594`. It reuses the handle at `0x2013c598` or calls `0x0c1accd8` from `0x0c1ab0bc`, then requests **15,000 ticks** at `0x0c1aae98` before dispatching by request type. The protection timer is independent of the two wait timers in the same queue.

The protector expiry entry at `0x0c1aab0c` tests the **current sound word**, not the type in the queue. Only the exact value `0x1f` reaches the extra test at `0x0c1aab18`. That call passes mask `0x80` to `0x0c1aa594`, which reads the halfword `0x2013bf96` and returns true when `mask & ~flags` is zero. In this caller the test is equivalent to **bit 7 is set**, not bit 7 clear and not a test of the entire halfword against `0x80`.

```c
if (current_sound_word == 0x1f && (flags & 0x80) != 0)
    request_protector_restart(15000);
else
    signal_prompt_worker(2);
```

The true branch can obtain a handle through the same protector descriptor at `0x0c1aab4e`, then requests another **15,000 ticks** at `0x0c1aab44`. All other checked cases use the prompt-worker handle `0x2013c574` and send mask 2 at `0x0c1aab28` or `0x0c1aab32`. The queue's known mask-2 branch performs local cleanup. The expiry routine signals that worker; it does not perform cleanup synchronously or guarantee an audible result.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x18f864,0x18f868)` | Playback flag pointer in the expiry leaf. |
| `[0x191840,0x19184c)` | Playback timer handle, flag and record pointers. |
| `[0x191d50,0x191d54)` | Playback flag pointer in the getter. |
| `[0x1925a4,0x1925a8)` | Local halfword pointer used by the protector predicate. |
| `[0x192b58,0x192b68)` | Protector current-word, worker, handle and record pointers. |
| `[0x193114,0x193120)` | Dispatcher protector handle, busy byte and current-word pointers. |
| `[0x19312c,0x193130)` | Dispatcher protector record pointer. |
| `[0x20bd30,0x20bd44)` | Exactly one 20-byte playback flag timer record. |

These ranges add 76 typed data bytes. The known names and protector record are not counted again, and the next bytes at `0x20bd44` are not included. The two callback entries and the direct getter add 88 instruction-candidate bytes in three disjoint spans. Run `python3 -B analysis/verify_xip_playback_timer_records.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_timer_records.py) checks the pinned record, descriptor calls, literal references and local predicate without running firmware or timers.
