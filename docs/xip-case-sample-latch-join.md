# Case input: two timers and a shared event latch

English | [Русский](xip-case-sample-latch-join.ru.md) · [Case input](peripherals.md) · [Power policy](board-power.md) · [App timer queue](xip-app-timer-queue.md)

Stock **1.1.0.90** separates sampling a level, accepting a state change and posting an event. The sampling timer requires a run of equal readings. The separate six-second request clears an event latch, **not** the saved level or the run counters. A new accepted level can replace an older pending latch deadline.

## Sample until a run qualifies

The call at `0x0c13f4ec` reaches setup at `0x0c07f6e4`, which installs the odd handler `0x0c07f539` for GPIO `0x51`. Setup and the handler use the same timer handle at `0x200d21d0` and the same record named `APP_BOX_DET`. They both reach the event helper at `0x0c081228`. It submits a 40-byte record with event `0x15` at +12. Registration at `0x0c08145a` supplies `0x0c080141`, whose call to `0x0c07f6d0` requests an initial **20 ticks** if the handle is present.

The timer entry at `0x0c07f584` reads the saved level S at `0x200c81c3`, not the incoming level, to choose the threshold and retry delay. A high sample clears the low counter and increments the high counter. A low sample does the reverse. Both comparisons use the new count.

| Saved S | Required equal samples | Retry ticks | Nominal ticks for a clean run |
| ---: | ---: | ---: | ---: |
| 0 | 10 | 15 | 155 |
| 1 | 30 | 20 | 600 |

For S = 0, nine highs followed by a low and nine more highs do **not** qualify. One more high qualifies at 20 + 19 × 15 = **305 ticks** in this model. At threshold the entry clears both counters and requests the polarity opposite the sampled level, including when a nonzero byte at `0x200ce810` prevents the saved level from changing.

## Accepted change versus delivered event

With that gate clear and a different level, the code stores S before entering the high or low latch helper. Both helpers check the byte at `0x200d2e95`. An equal latch returns without posting and without requesting a new clear. A distinct latch is stored before the timer request, then the code submits the indicated event through `0x0c07f7f8`.

| Sample | Helper | New latch | Event |
| --- | --- | ---: | --- |
| High | `0x0c080ef8` | 1 | `0x0b` |
| Low | `0x0c080f40` | 2 | `0x0a` |

Both requests use operation zero, selector zero, delay 6,000 ms, callback `0x0c07fe41` and argument zero. The [queue](xip-app-timer-queue.md) matches by callback word, not event number. With an initially empty queue and successful insertion, a high event at 0 ms and a low event at 1,000 ms therefore leave **one** pending clear at 7,000 ms, not separate clears at 6,000 and 7,000. The callback at `0x0c07fe40` only clears the latch. This is separate from the [bud-event state machine](xip-bud-debounce-timer.md). No mapping of high and low to physical lid positions or measured hardware timing is assumed.

## Checked file spans

Half-open file offsets in the unpacked image:

| Range | Use |
| --- | --- |
| `[0x062fc4,0x062fc8)` | Transition gate |
| `[0x06757c,0x067584)` | Handler's handle and record references |
| `[0x06766c,0x067680)` | Saved level, counters, timer and handler |
| `[0x0676e0,0x0676e4)` | First wait |
| `[0x067734,0x067744)` | Setup references |
| `[0x067e48,0x067e4c)` | Cleared latch |
| `[0x068f38,0x068f40)`, `[0x068f80,0x068f88)` | Both latch and callback pairs |
| `[0x069560,0x069564)` | Initial event handler |
| `[0x1a0e04,0x1a0e10)`, `[0x1c0324,0x1c0338)` | Timer name and descriptor |

## Reproduce

The [checker](../analysis/verify_xip_case_sample_latch_join.py) tests 24 local threshold combinations: 18 leave S unchanged, two change S but suppress a duplicate latch, and four request an event. These are logic cases, not observed frequencies or a claim that every combination occurs naturally.

```sh
python analysis/verify_xip_case_sample_latch_join.py unpacked.bin
```
