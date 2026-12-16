# Idle shutdown policy (1.1.0.90)

English | [Русский](board-power.ru.md) · [Battery reporting](battery-reporting.md) · [Case input](peripherals.md)

The earbud firmware has an **idle shutdown counter of 120 qualifying observations**, not an unconditional two-hour sleep timer. The qualification tests, timer and eventual shutdown request are distinct. This is static analysis of an earbud image, with no case firmware, runtime timing or power measurement.

See also: [Case input: sampling and event suppression](xip-case-sample-latch-join.md).

## Counting and rearming

Startup calls `0x0c078618` at `0x0c0fd61e` after the gauge initializer. The routine uses a word at `0x200ce6f4`. Its conditions are evaluated in this order:

| Condition on this call | Counter | Requests a new callback? |
| --- | --- | --- |
| The record-list predicate `0x0c077e8c()` returns nonzero | Clear | **No**. Returns at `0x0c078628`. |
| Either of two box-state values is 2 or 4 | Clear | Yes |
| Neither condition matches and incremented count ≤119 | Save incremented count | Yes |
| Neither condition matches and incremented count is 120 from a zero start | Clear; call `0x0c0785a0(1)` | Yes, even if the request handler declines |

The first predicate gets the record count through `0x0c141904`, copies each available record via `0x0c141958`, and returns nonzero if any record makes `0x0c120170()` return 2. That classifier calls a six-byte comparison against field `0x201047f6`. Here the code does not test a media-playing flag. This establishes a record-list condition, not a promise that any specific Bluetooth connection always stops the timer. The no-rearm path means only that **this invocation** does not schedule another callback; it does not cancel other scheduled work.

The two state readers `0x0c1178a4` and `0x0c1178bc` read halfwords at `0x20104498` and `0x2010449a`. Callsite `0x0c11d162` feeds both into the same box-state name lookup `0x0c11b5cc`. The table at `0x2c21f7d4` labels 0…4 as `BOX_UNKNOWN`, `IN_BOX_CLOSED`, `IN_BOX_OPEN`, `OUT_BOX`, and `OUT_BOX_WEARED`. The counter tests their **low bytes**. It resets and rearms for `IN_BOX_OPEN` or `OUT_BOX_WEARED` on either field. `IN_BOX_CLOSED` by itself does **not** enter this reset branch. These names do not identify GPIO polarity or establish that a failed sensor always prevents shutdown.

At `0x0c07863c`, rearming passes **60,000** to the app timer helper `0x0c07b6dc`, with odd Thumb callback pointer `0x0c078619`. This is consistent with a nominal minute interval, not an observed device time: the helper converts the delay through `0x0c1b5f70` before storing an absolute deadline, and the RTOS tick setup uses 1,000 Hz. If the first qualifying observation happens immediately, there are **119 intervals** from that observation to the 120th. From a preceding nonqualifying observation that reset and rearmed the timer, there would instead be 120 intervals if all following observations qualify. Queue delays are not included.

## What happens at expiry

- `0x0c0785a0` first tests `0x200ce810` through `0x0c07afbc`, then `0x200f812c` through `0x0c0779d0`. It returns if either is nonzero. The counter resets before this call, so a denied request does not retry each minute starting from 119.
- On acceptance, a nonzero result from `0x0c091aa4(4)` causes a request for sound `0x46` through `0x0c081bdc`; the sound is documented in [low-battery sound routing](power-prompts.md). The path then sets the pending byte `0x200f812c` to 1 at `0x0c0fd320`. If its argument was nonzero and `0x0c077cc8()` returns nonzero, it also sends a peer-related record with selector 3 at `0x0c0785ee`. Sending that record is not a prerequisite for the local shutdown request.
- The common local path `0x0c0fd2b8` reaches `0x0c0948a0`. That function clears flags `0x30` on the same handle and then sets flag `0x04`. The consumer checks the bit at `0x0c094a00` and reaches the shutdown branch, including call `0x0c0a2300` at `0x0c0949e6`. This traces a request to the board power path, rather than a CPU idle/sleep instruction in the timer callback.

## A separate window after an accepted case edge

After the [GPIO transition is accepted](peripherals.md), the high path calls `0x0c080ef8` from `0x0c07f600`; the low path calls `0x0c080f40` from `0x0c07f656`. Both check the same latch byte at `0x200d2e95`. When the latch already equals the requested value, the helper returns without posting. Otherwise it stores the value, schedules the clear callback `0x0c07fe41` for 6,000 units, and posts a separate application event.

| Accepted level | Latch | Queued event | Registered handler |
| --- | ---: | ---: | --- |
| High | 1 | `0x0b` | `0x0c080e98` |
| Low | 2 | `0x0a` | `0x0c080dec` |

`0x0c07fe40` clears the latch. A request for the opposite value is not suppressed by this comparison. The GPIO debounce, this latch window, and the long idle shutdown counter are separate mechanisms. Neither the latch nor the asynchronous events identify a physical LED color.

Run `python3 analysis/verify_board_power.py unpacked.bin` to check the branch, pointer, label and timer anchors. It reads the image and does not run firmware.
