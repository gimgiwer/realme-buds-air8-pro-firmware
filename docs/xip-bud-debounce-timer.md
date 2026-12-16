# Case, dock and wear events: when a pending change is delivered

English | [Русский](xip-bud-debounce-timer.ru.md) · [Capacitive wear detection](capsensor.md) · [Case input](case-and-wear-transition.md) · [RTX tick rate](rtos-threads.md)

Stock 1.1.0.90 handles **opening the case immediately**, but requests **900 ticks for closing** and **50 ticks for docking, undocking or changing wear state** on the accepted local transitions below. A second event can cancel or flush a pending change before expiry. These are nominal timer arguments, not measured latencies from a physical action.

## Local event and state tables

At `0x0c110bd8` the setup obtains a mutex and timer only when their handle slots are empty. It stores the handles at `0x20103c50` +4 and +0, then writes `0x00010010` at +8 even on the reuse path. That initializes the **pending event** at +8 to `0x10` and the **committed state** at +10 to 1. The timer descriptor spells the name `BUD_DEBOUCE_TIMER`, without the N in DEBOUNCE. Its first word `0x0c110961` identifies the Thumb callback. The mutex is `BUD_EVT_MUTEX`.

The state label selector at `0x0c11b5cc` indexes five pointers. The event label helper at `0x0c11b590` uses eight-byte records with a low-halfword key and a name pointer. Only seven rows are used here. The local wear keys 21 and 22 are **not** the capacitive callbacks 23 and 24 or the identically numbered volume gestures.

| State | Label | NONE | CASE_OPEN | CASE_CLOSE | DOCK | UNDOCK | WEAR_UP | WEAR_DOWN |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 0 | BOX_UNKNOWN | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1 | IN_BOX_CLOSED | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| 2 | IN_BOX_OPEN | 0 | 2 | 1 | 0 | 3 | 0 | 0 |
| 3 | OUT_BOX | 0 | 0 | 0 | 2 | 0 | 4 | 0 |
| 4 | OUT_BOX_WEARED | 0 | 0 | 0 | 0 | 0 | 0 | 3 |
| | Event key | 16 | 17 | 18 | 19 | 20 | 21 | 22 |
| | Projection | 0 | 2 | 1 | 2 | 3 | 4 | 3 |
| | Timer ticks | 0 | 0 | 900 | 50 | 50 | 50 | 50 |

## Committed and pending changes

The handler at `0x0c1109e4` reads a halfword at `table[7 * row + event - 16]`. With no pending event, the row is the committed state. A zero result or a result equal to the selected row does nothing. That leaves six changes among 35 cells: repeated CASE_OPEN in state 2 has a nonzero entry but still does nothing. On an accepted zero-delay change the handler commits the result and forwards the raw key. Otherwise it saves the key and asks `0x0c1ad398` to start the timer. The [1,000 Hz tick](rtos-threads.md) makes these requests nominally 900 or 50 ms.

With a pending event the row is instead its **projected state**. A zero or unchanged result leaves the previous request alone. Otherwise the handler calls the stop wrapper at `0x0c1ad3bc`. If the result equals the committed state it clears the pending key without forwarding either event. If not, it commits and forwards the earlier key first, then handles the new request. For example, from state 2 an UNDOCK followed by DOCK cancels both. UNDOCK followed by WEAR_UP instead commits state 3, forwards key 20 and requests another 50 ticks for key 21.

At expiry `0x0c110960` skips an empty slot. Otherwise it writes the projected halfword to +10, forwards the **original key** to `0x0c11d13c`, then restores the empty marker at +8. The analysis stops at that local handoff. The host model checks all 35 idle combinations and all seven next inputs for each of the five pending pairs produced by those combinations: **27 keep, 5 cancel, 3 flush then rearm**. It assumes ordinary sequential calls, not successful delivery on hardware or any particular timer race outcome.

## Checked file spans

The 28 ranges cover **557 bytes**. Seven literal pools contribute 184 bytes. The two records and names account for 68 bytes. The projection `[0x2075a8,0x2075b6)`, matrix `[0x2075b8,0x2075fe)` and delays `[0x207600,0x20761c)` contribute 112 bytes. Five state pointers and seven event rows occupy `[0x2077d4,0x207820)`; their twelve NUL-terminated names contribute 117 bytes. The two gaps between the numerical tables are not classified as entries.

The direct setup call at `0x0c11af1e` and the timer record supply two walk roots. Six specific diagnostic calls end through `0x0c1435c4` and its checked call at `0x0c1435ee` to the [terminal veneer](xip-playback-difference-history.md). Only those paths lose fall-through. No other callers are generalized from the name of a helper.

**Reproduce:** `python3 -B analysis/verify_xip_bud_debounce_timer.py unpacked.bin`. This reads the pinned image and tests local transitions on the host without running the firmware.
