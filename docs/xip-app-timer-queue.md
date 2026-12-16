# Main XIP: shared application-timer queue

English | [Русский](xip-app-timer-queue.ru.md) · [Case and wear](case-and-wear-transition.md) · [Battery and NTC](peripherals.md) · [RAM1 timebase](ram1-audio.md) · [Playback timers](xip-playback-timer-records.md)

The local app-timer helper in stock **1.1.0.90** multiplexes **30 pending records through one RTOS timer** named `QC_OSTIMER`. The same helper accepts the case-to-wear retry and the periodic peripheral callback. It is not the 15-record hardware [debounce pool](xip-timer-audio-labels.md), nor the separately registered playback timers. This is a static trace of ordinary local enqueue, dispatch and cancellation paths, not observed scheduling delay.

## Packed queue and ordinary requests

The helper at `0x0c07b6dc` receives operation, dispatch selector, delay, callback and argument in that order. The first creation path zero-fills 420 bytes at `0x200ceb44` via `0x0c07b81e..0x0c07b826`. Both insertion and dispatch use a **14-byte stride** and stop at 30 rows, so the buffer ends just before the separate timer handle at `0x200cece8`. The mutex handle at `0x200cecf4` is separate. Its creation passes the record for `qc_ostimer_mutex`, not another timer descriptor.

| Row offset | Width | Meaning in the observed path |
|---|---:|---|
| `0x00` | 1 | Pending flag; insertion writes 1. |
| `0x01` | 1 | Dispatch selector; zero uses the direct callback path. |
| `0x02` | 4 | Absolute system-counter deadline, not the original delay. |
| `0x06` | 4 | Exact callback word, including its Thumb bit. |
| `0x0a` | 4 | Callback argument; the fifth insertion argument. |

For **operation zero**, `0x0c07b736..0x0c07b74c` scans active rows by index for the first exact callback word, independently of the stored argument. A match is reused; without a match, `0x0c07b7da..0x0c07b7e2` selects the first free row. A nonzero operation starts directly at that free-row search. The writes at `0x0c07b770..0x0c07b794` replace the row's selector, flag, argument, callback and deadline. In the case-state setter, `0x0c080daa` and `0x0c080dda` both request operation zero for `0x0c07ff45`: the former passes delay 200 and argument 0, the latter delay 100 and argument 1. Therefore, a second request for this callback **replaces the first pending match** rather than necessarily creating a second retry. The separate 15,000-unit case-clear callback `0x0c07fe4d` is a different key. The periodic peripheral request at `0x0c07603e` uses operation zero and delay 10,000 for `0x0c076009`.

The lookup/cancel helper at `0x0c07b87c` also stops at the first active callback-word match. Its first argument selects cancellation: the nonzero branch at `0x0c07b8dc` clears the **whole 14-byte row**, while zero leaves the row intact. Two ordinary [wear-policy](wear-behavior.md) call sites at `0x0c081dfc` and `0x0c081eda` use the remove form for their respective delayed callbacks. The helper does not itself call the RTOS timer start routine.

## Due rows and next wake

The record at flash `0x2c1d821c` supplies Thumb callback `0x0c07b5d9`; the constructor wrapper at `0x0c1accd8` passes the callback and the attributes immediately following it as separate arguments. The queue creates it with type 0 (one-shot) and argument 0. The kernel expiry path at `0x0c1ad0a2..0x0c1ad0a8` does not automatically reinsert type 0; type 1 takes the reinsert call at `0x0c1ad0e2`. Its callback body at `0x0c07b5d8` takes two system-counter readings: the first is the baseline for the next rearm calculation, and the second is used for all due comparisons on this dispatch. At `0x0c07b62e..0x0c07b634` a deadline **equal** to that second sample is due. The body reads the selector, argument and callback, then clears the row **before** its direct call at `0x0c07b65e`. Ready rows are encountered in **row-index order**, not reordered by deadline. A nonzero selector can use a separate registered dispatcher; its downstream effects are not covered here.

The insertion path builds the absolute deadline with a fresh system-counter reading and the delay-to-system-ticks helper, through `0x0c1b5f70` to `0x002b7294`. Its independent earlier reading is for the start-delay baseline. The next-deadline scan `0x0c07b518` samples the counter again. For ordinary timestamps away from counter wrap, it selects the smallest pending deadline unless a pending row is at most one converted millisecond away (or already due); in that case, it reports its own reading **plus** one converted millisecond. With no pending row after dispatch, `0x0c07b67e` calls the stop helper instead of rearming.

The start-delay calculation converts the **two absolute timestamps separately** to rounded whole milliseconds via `0x0c1b63b0` → `0x002b7344`, subtracts them, and floors the requested duration at **20 RTOS ticks**: a rounded next value below the rounded baseline also takes the 20-tick branch. This does not round a difference of system ticks. The nominal initial system-counter rate is 16,000 Hz, distinct from the 1,000 Hz RTOS configuration. The compare, conversion and remaining-time minimum do not guarantee a 20 ms callback period or a 20 ms minimum elapsed time for every individual record: several rows can share one callback dispatch.

```text
deadline = fresh_system_counter() + delay_to_system_ticks(delay)

# Nominal non-wrapping timestamps, active rows only.
tick_1ms = delay_to_system_ticks(1)
if any(deadline - tick_1ms <= next_scan_now):
    target = next_scan_now + tick_1ms
else:
    target = min_pending_deadline()
next_start_ticks = max(20, rounded_ms(target) - rounded_ms(start_baseline))

# Selector zero, separate due scan; copy fields before clearing each row.
for row in ascending_row_index:
    if row.active and row.callback and due_sample >= row.deadline:
        callback, argument = row.callback, row.argument
        clear(row)
        callback(argument)
```

As a numerical check at the nominal system-counter rate, target 3,208 and baseline 2,871 round to 201 ms and 179 ms, so the rearm request is 22 ticks. Subtracting the raw stamps first and rounding once would give 21 instead. In a separate synthetic due scan, row 0 with deadline 4,032 is visited **before** row 1 with deadline 3,200 when both are due at 4,032. No device action is required to exercise these examples.

## Checked file spans

**116 bytes** in eight half-open ranges: five directly read literal pools `[0x063590,0x063594)`, `[0x0635d0,0x0635d4)`, `[0x0636cc,0x0636dc)`, `[0x063868,0x06387c)`, `[0x0638f0,0x0638f8)`; two exact NUL-terminated names `[0x1a0de8,0x1a0df3)`, `[0x1c0208,0x1c0219)`; and the contiguous timer descriptor plus mutex attributes `[0x1c021c,0x1c0240)`. The timer descriptor has its callback word followed by four attribute words `(name, 0, 0, 0)`; the mutex record has `(name, 11, 0, 0)`. The surrounding NOPs and name alignment are excluded.

The [offline checker](../analysis/verify_xip_app_timer_queue.py) pins the unpacked image and verifies the names, records, instruction witnesses, clock words and finite queue examples. It does not execute the target or take runtime measurements.
