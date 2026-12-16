# Wear controls: three different intervals

English | [Русский](xip-wear-media-timing.ru.md) · [Wear and media behavior](wear-behavior.md) · [Application timer queue](xip-app-timer-queue.md)

The stock **1.1.0.90** wear-related media paths use three different time rules. Deferred Play or Pause requests use **1,000 ms**. A separate timer requests **1,500 ms** before clearing two cooldown flags. Another function consumes a saved timestamp and checks whether a **rounded difference** is at most **1,200 ms**. It does not schedule a third timer. None of these intervals is a measured phone response or a deadline to put a bud back in.

## One cooldown for the last local selection

At `0x0c0f9ee4` the local caller maps `0x46` to zero and the other admitted values to one. The setter at `0x0c081d0c` replaces **both** bytes on each visit:

| Setter argument | Play cooldown at `0x200d2e99` | Pause cooldown at `0x200d2e9a` |
| --- | ---: | ---: |
| Zero | 0 | 1 |
| Nonzero | 1 | 0 |

Both branches ask `0x0c07b87c` to cancel the first pending match for `0x0c081a19`, then pass the same callback to `0x0c07b6dc` with delay 1,500, selector zero and argument zero. Its body at `0x0c081a18` clears both bytes. This is a cancel-and-requeue request, not two independent per-device countdowns or a guarantee of successful scheduling.

The delay of 1,000 belongs to a different pair. The insertion path at `0x0c081df8` can cancel delayed Pause; `0x0c081e08` can request delayed Play. The removal path at `0x0c081ed6` can cancel delayed Play; `0x0c081f14` can request delayed Pause. The queued Play entry `0x0c081c39` clears the selected timestamp **before** its eligibility and cooldown checks. The queued Pause entry `0x0c081c6d` sets the marker on success without writing a timestamp. These calls are conditional, not a fixed sequence of four actions.

## The timestamp is consumed once

The immediate Pause path at `0x0c081ef0` saves the current system counter at `0x200d2ebc + 4*i` and sets a byte at `0x200d2eb8 + i`, with i the selected device index. The test at `0x0c081e44` uses its first counter reading for the subtraction. It performs another counter read but **retains the converted first difference** in r6; it rereads the timestamp only to test it for zero. The following is the stable-slot case:

```text
delta = (first_now - stamp[i]) mod 2^32
elapsed_ms = (1000 * delta + floor(f / 2)) // f
accepted = stamp[i] != 0 and elapsed_ms <= 1200
stamp[i] = 0
```

The check at `0x0c14b66c` branches on that result. On success it reads the separate marker through `0x0c081d54`. If already nonzero, the local code rejoins the other path; otherwise `0x0c14b75e` calls `0x0c081d64` to set the marker to one. Consuming the timestamp is therefore not the same operation as clearing the marker. In contrast, `0x0c080730` and `0x0c080736` explicitly request clearing both for one index through two distinct calls.

## Exact boundary with the initialized rate

At the [initialized system rate](ram1-audio.md) of 16,000 ticks per second the two requested durations correspond to 16,000 and 24,000 counter ticks. A nonzero timestamp passes the one-shot test through a difference of **19,207 ticks**. At **19,208** the rounded result becomes 1,201 ms. For instance, a stamp of 1 and a first reading of 19,208 give a difference of 19,207 and pass. Rounding the two absolute readings first and then subtracting, as in the separate timer rearm calculation, would give 1,201 ms and the opposite result. Live clock rates, task scheduling and simultaneous changes to a slot are not assumed.

## Checked file spans

Half-open offsets in the unpacked image. The two system veneers were previously followed as code; the literals below are counted once as data.

| Range | Use |
| --- | --- |
| `[0x069a24,0x069a2c)` | Both cooldown byte pointers |
| `[0x069c64,0x069c6c)`, `[0x069c98,0x069ca0)` | Delayed Play and Pause state |
| `[0x069d48,0x069d54)` | Setter byte pointers and common callback |
| `[0x069d60,0x069d64)`, `[0x069d6c,0x069d70)` | Marker getter and setter |
| `[0x069e38,0x069e40)` | Cancel Pause, request Play |
| `[0x069e78,0x069e7c)`, `[0x069e88,0x069e8c)` | Timestamp test and clear |
| `[0x069f28,0x069f2c)` | Cancel Play |
| `[0x069f30,0x069f38)`, `[0x069f38,0x069f3c)` | Immediate Pause state and delayed Pause entry |
| `[0x19e29c,0x19e2a0)`, `[0x19e3bc,0x19e3c0)` | Counter read and rounded conversion entries |

## Reproduce

The [checker](../analysis/verify_xip_wear_media_timing.py) verifies the two timing helpers, callback words and 224 synthetic single-slot cases, including a second read after consumption. It does not run the firmware.

```sh
python analysis/verify_xip_wear_media_timing.py unpacked.bin
```
