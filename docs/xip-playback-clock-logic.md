# Local A2DP stream recheck: control flow and slot choice

English | [Русский](xip-playback-clock-logic.ru.md) · [Timer registration](xip-media-init-labels.md) · [Stream lifecycle](stream-lifecycle.md)

The **1.1.0.90** stream-recheck timer does not select or start audio in its expiry callback. At `0x0c1a0704` it tries to queue the deferred worker `0x0c1a1360` with the originating device record. This worker has three distinct paths: a shared rescan flag and two per-record states. It sometimes chooses the **last eligible slot**, not the first or the one that owned the timer.

The pseudocode describes the **74 instructions** in the worker's XIP span `0x0c1a1360..0x0c1a141e`. Helper names describe only their observed roles here, not original symbols. The two identical slot-selection loops are combined for readability. Ordinary local active-slot values are 0–2 or the no-selection value `0xff`; this is not a model of inputs outside that state.

```c
// B(p, k): read a byte; W8(p, k, v): write a byte.
// G is the local device array at 0x2011e054; 0xff means no active slot.

uint8_t last_eligible_slot(void) {
    uint8_t pick = 0xff;
    for (unsigned i = 0; i < 3; ++i) {
        Device *d = slot_record(i);                 // 0x0c14e750
        if (B(d, 0x4d) != 0 && B(d, 0x52) == 0)
            pick = i;
    }
    return pick;
}

void recheck(Device *origin) {                      // 0x0c1a1360
    uint8_t old_active = B(G, 0x453);
    Device *active = slot_record(old_active);
    uint8_t pick;

    if (B(G, 0x457) != 0) {
        W8(G, 0x457, 0);
        pick = last_eligible_slot();
    } else {
        uint8_t state = B(origin, 0x9b);
        if (state == 2) {
            W8(origin, 0x9b, 0);
            if (old_active != 0xff || B(origin, 0x4d) == 0)
                return;
            pick = B(origin, 0x0a);
        } else if (state == 1) {
            W8(origin, 0x9b, 0);
            if (old_active != 0xff) {
                if (B(active, 0x4d) != 0)
                    return;
                if (B(G, 0x453) == old_active)
                    clear_old_selection(old_active); // 0x0c1a069c
            }
            pick = last_eligible_slot();
        } else {
            return;
        }
    }

    if (pick == 0xff)
        return;
    if (local_focus_step(slot_record(pick), 1, 1, 1) == 1) // 0x0c19fc00
        return;
    tail_continue_for_slot(pick);                   // tail branch to 0x0c1a1310
}
```

| Worker path | Exact evidence and distinction |
| --- | --- |
| Shared rescan | Branch at `0x0c1a1374`, clear at `0x0c1a139e`. This path bypasses the originating record's +`0x9b` read and does not clear it. |
| Record state 2 | Clear at `0x0c1a1386` happens before returning for an active slot or a nonstreaming origin. On success it uses the origin's stored slot byte +`0x0a`; it neither scans all slots nor checks +`0x52` here. |
| Record state 1 | Clear at `0x0c1a13e2` precedes the early return for an active streaming record. For a nonstreaming active record, the worker rereads the active ID at `0x0c1a13f0` and only calls `0x0c1a069c` if it still matches the earlier ID. That helper writes `0xff` to the active slot byte at `0x0c1a06b2`, before its downstream calls. |
| Common continuation | The scans at `0x0c1a13a2` and `0x0c1a13fc` visit all three records in ascending order and overwrite the candidate on each match. The call at `0x0c1a13ca` stops the continuation **only if** its result equals 1. Otherwise the worker tail-calls the next local routine with the selected slot. |

The slot getter uses `G + 0x170 × slot` for indices 0–2. The worker's literal holding `G` occupies unpacked file range `0x189420..0x189424`; it is data, not a trailing instruction. This analysis stops at the local continuation. It does not show that a handover succeeded, that a stream reached the audio driver, or how endpoints behave on the link.

Run `python3 -B analysis/verify_xip_playback_clock_logic.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_playback_clock_logic.py) verifies the digest, every instruction in the worker body, the timer-to-mailbox callback chain, and the bounded field write in the cleanup helper. It does not execute the image or access a device.
