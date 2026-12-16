# Boot clock request: releasing slot 27 does not force the clock down

English | [Русский](xip-boot-clock-request.ru.md) · [Initial RAM1 clock words](ram1-audio.md) · [RTOS tick rate](rtos-threads.md)

Stock 1.1.0.90 starts a timer for **10,000 ticks** and requests level **11** for slot **27**. Its expiry callback changes that request to zero. The change is local to one requester. Another slot can keep the highest level, and the same raw level can have different owners. The levels below are indices, not frequencies in MHz.

## One boot timer and two calls

At `0x0c0fd79c` the code loads the handle-slot address `0x200f8120`. The branch at `0x0c0fd7ee` reuses a nonzero handle or reaches the constructor call at `0x0c0fdab4`. Its descriptor names `APP_STAYING_AT_HIGHEST_FREQ_AFTER_BOOT_UP_TIMEOUT_TIMER` and supplies the odd callback pointer `0x0c0fd041`. Both paths reach the start request at `0x0c0fd7fc`, then call `0x0c0fee38` with arguments 27 and 11. The timer-start return value does not select whether this request is made. The period is nominally ten seconds on the [1,000 Hz timebase](rtos-threads.md).

The callback at `0x0c0fd040` passes 27 and 0 to the same entry. In both cases the selector bit for 27 is clear in `0x30468000`; the extra high-bit term is also zero. This routes the request directly to `0x0c09aa44`.

## Which slot controls the result?

The ordinary active-owner path uses a 48-byte vote array at `0x200b9ac8`, an owner byte at `0x200b96f0` and a floor at `0x200b96f1`. The latter two are initially stored as **48 and 0** in RAM1. The stored 48 is outside slots 0–47 and reaches a separate helper; it is not the first active owner. The reconstruction below starts with a valid current owner holding a maximum request.

1. Read the previous owner's value **before** overwriting the caller's slot. A higher request takes ownership. An equal request also takes ownership, but without a level change.
2. A lower request by a different owner leaves the winner unchanged. A lower request by the current owner triggers a scan from slot 0 through 47. The comparison only replaces the best on a **strictly** higher value, so the first maximum wins a rescan.
3. When comparing effective levels, the routine substitutes 3 for a zero raw value and then applies the floor. This is not a blanket lower bound of 3 for raw levels 1 and 2. Equal effective levels skip the local transition calls.

For example, if slots 3, 27 and 42 all hold 11 and 27 owns the maximum, releasing 27 selects slot 3 and still leaves level 11. If 27 was the only nonzero requester, all raw values become zero and a zero floor yields effective level 3 on the checked path. This does not establish the running clock, actual timer dispatch time or power consumption.

## Checked file spans

The 20-byte timer record `[0x205f24,0x205f38)`, 56-byte name `[0x1a19e0,0x1a1a18)`, stored owner and floor `[0x00b5a0,0x00b5a2)` and four literal pools totaling 24 bytes account for **102 data bytes**. The descriptor identifies an eight-byte callback; adjacent code is not inferred from the name.

**Reproduce:** `python3 -B analysis/verify_xip_boot_clock_request.py unpacked.bin`. The host checks 6,768 single-competitor combinations across 47 other slots, 12 levels and 12 floors, plus separate ownership and tie examples. No firmware or hardware was run.
