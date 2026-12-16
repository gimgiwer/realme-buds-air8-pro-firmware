# Battery plug-event debounce: the first count and a reversal

English | [Русский](xip-battery-plug-debounce.ru.md) · [Periodic battery sampling](xip-battery-sample-cadence.md) · [Battery sample window](xip-battery-sample-window.md) · [Case and wear events](xip-bud-debounce-timer.md) · [RTX tick rate](rtos-threads.md)

Stock 1.1.0.90 uses a separate timer named `APP_BATTERY_PLUGINOUT_DEBOUNCE`. An unchanged initial reading qualifies on the **second timer visit**. A change during a visit resets the count to zero, so the new value must match on **three more visits**. These numbers assume serialized visits, no other counter writes and successful timer requests. They are not a measured contact delay.

## What the timer reads

The constructor at `0x0c0fcada` uses the 20-byte record at file offset `0x205e8c` if the timer handle is empty. The descriptor contains Thumb address `0x0c0fc389`, a name pointer and three zero words. The handle at `0x200f8104` is separate from the pending value at `0x200f8100` and count at `0x200f80fc`.

At `0x0c0a1960` the local reader requests a halfword for selector `0x305e`, toggles bit 2 and extracts that bit. Both the initial path and timer callback interpret **reader result zero as candidate 1**. Thus the candidate follows bit 2 of the returned halfword, not the inverted value. This does not assign physical polarity to insertion or removal.

An event with byte 5 at bits 16–23 reaches `0x0c0fc8b0`. It reads again rather than trusting the supplied low bit. It stores the fresh candidate, seeds the count at 1 and requests the corresponding timer interval. The local callback at `0x0c0fc4f8` prepares a module-2 message with word `0x00050001` for argument zero or `0x00050000` otherwise. This identifies matching local fields, not observed ordering of external events.

## Matching and changing readings

At `0x0c0fc388` a match increments the count and compares the new value with 2. At 1 or 2 the callback requests another period. At 3 it reaches the common local handoff for that value. A mismatch stores the new candidate, clears the count and requests the period for the new value. The branch for a change to 1 has additional local calls and rechecks the count afterward.

| Candidate | Requested ticks | Initial reading to stable handoff | Change visit to stable handoff | Handoff word |
|---:|---:|---:|---:|---|
| 0 | 50 | 100 | 150 | `0x00010000` |
| 1 | 150 | 300 | 450 | `0x00010001` |

These are sums of requested ticks. The [1,000 Hz timebase](rtos-threads.md) gives the same nominal numbers in milliseconds. The change column excludes the time already spent waiting to observe the new value. For example, initial 0 followed by four visits reading 1 requests 50 + 150 + 150 + 150 = **500 ticks** in total. The first 1 sets the count to zero; only the last three increment it.

The common handoff at `0x0c0fc3ea` submits module 2, reinstalls the callback and requests a timer stop. A separate helper at `0x0c0fcb30` can clear the count when driver byte +4 is not 1. The table therefore does not predict every interleaving or treat this signal as a finished battery percentage.

## Checked file spans

Six directly addressed literal pools occupy **68 bytes**. The record `[0x205e8c,0x205ea0)` and the NUL-terminated name `[0x1a19c0,0x1a19df)` add 51 bytes. The two callback words used as Thumb roots come from the timer descriptor and the local reinstallation call. A root supports the static instruction walk; it does not prove a callback executed.

**Reproduce:** `python3 -B analysis/verify_xip_battery_plug_debounce.py unpacked.bin`. The host checks all 65,536 halfword projections and 128 fixed histories of an initial value and six visits. First confirmations on visits 1–6 have counts **0, 32, 0, 8, 8, 6**; **74** histories are not yet confirmed. These are exhaustive host cases, not frequencies measured on the earbuds.
