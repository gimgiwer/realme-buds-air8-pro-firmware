# Main XIP: capacitive gesture timing and candidate selection

English | [Русский](capsensor-gesture-timing.ru.md) · [Gesture settings](gesture-settings.md) · [Flash defaults](capsensor-state-init.md) · [Capacitive sensing](capsensor.md)

The local classifier in **1.1.0.90** separates a provisional result, the saved per-lane candidate and the final returned code. The exact timing comparisons below use unsigned halfword configuration fields and signed scaled differences of recorded counters. These values do not identify elapsed wall-clock time, a physical sensor or a public gesture event.

See also: [Wear detection: two history stability tests](capsensor-wear-history-stability.md).

## Release and held phases

The shared configuration begins at `0x2c21f4d0`. The two strict release bounds and two held-phase limits are distinct from the four previously documented fields equal to 400.

| Offset | Stored halfword | Ordinary comparison |
|---|---:|---|
| `0x0c` | 450 | Scaled release difference strictly below this value at `0x0c10dbec..0x0c10dbee`. |
| `0x0e` | 20 | Lower release limit when the saved candidate is at most 7, read at `0x0c10dbe8`; otherwise the lower limit is zero. |
| `0x10`–`0x16` | 400 each | Four distinct fields in the phase/candidate exit paths. The finalizer also uses only `0x10` at all three selected lanes. |
| `0x18` | 1600 | First held-phase threshold, read at `0x0c10d728`; equality passes this comparison. |
| `0x1a` | 5000 | Used **minus** the first threshold for the second held-phase check at `0x0c10d634..0x0c10d648`. Equality to 3400 passes this comparison. |

The release path at `0x0c10db90..0x0c10dbf8` scales a difference by the working halfword at `0x200cd9b6`. With its earlier phase gates taken, it writes provisional code 8 only for **lower < difference < 450**. At/below the lower bound or at/above the upper bound, this branch chooses 4 instead. The suppress byte at `0x20102f54` can replace either with zero before the provisional result is written at `0x0c10d24c`. With a fresh candidate, 20 yields 4, 21 yields 8 and 450 yields 4 before suppression. These are arithmetic examples in scaled units, not timestamps read from the device.

The hold check uses the same working scale but takes its own difference. Once the first threshold passes, the selected branch clears an auxiliary lane byte and writes phase 2 at `0x0c10d768`. It can propose 6 when the saved candidate is not 8 and the separate guard byte is clear; when the saved candidate is 8, `0x0c10db22` chooses provisional 43 instead. The phase-2 check subtracts the two configuration limits before comparing with the newly scaled phase difference. At the initial scale of 25, 64 counter increments reach 1600 and 136 increments reach 3400. Neither calculation says that every uninterrupted hold emits a code at those counts.

## Bounded candidate dispatch

The instruction `0x0c10d3be` reads a little-endian `u16` branch displacement from the table at `0x0c10d3c2` and doubles it relative to the table base. The preceding unsigned comparison at `0x0c10d3b8..0x0c10d3ba` bounds this instruction to indices 0–42. All **43** entries and **nine** unique local destinations are checked; 35 entries share the destination `0x0c10d514`.

| Saved candidate | Destination |
|---:|---|
| 0 | `0x0c10d968` |
| 8 | `0x0c10d90c` |
| 9 | `0x0c10d4fa` |
| 10 | `0x0c10d9a2` |
| 11 | `0x0c10d98c` |
| 12 | `0x0c10d9f4` |
| 41 | `0x0c10d8f6` |
| 42 | `0x0c10d89e` |

For each ordinary branch accepting provisional code 8, the internal saved-code ladder is **0 → 8 → 9 → 10 → 11 → 12 → 41 → 42**. Candidate 42 does not increment again on that provisional input. A branch can store a higher saved candidate while returning another code from this call: the common update at `0x0c10da0c..0x0c10da14` sets the immediate return to 4. The extra steps do not establish counts of physical taps or additional app-visible gestures.

## Finalizer: highest candidate first, then its time gate

The route at `0x0c10d8da..0x0c10d8f2` reaches the finalizer after all three tested phase bytes are clear. The finalizer at `0x0c10b910` reads candidate bytes at offsets 0, 2 and 4 of `0x20102974`. It selects the **highest unsigned code**, with ties resolved in favor of the **lowest lane index**. Only then does it read the two matching counter words (offset 0, 8 or 16 within the two supplied arrays) and check the scaled difference against the first 400 field. It does not choose the lane with the greatest elapsed difference or try the next lane if the selected one is not ready.

The failure path at `0x0c10b976` returns zero without clearing. The success path at `0x0c10b93e..0x0c10b952` clears the three saved candidate bytes, three working words at `0x20102b0c` and three baseline bytes at `0x200cd9bc`. It returns the selected code; the clear depends on the elapsed comparison, not on whether that code is nonzero.

```text
i = lowest_index_with_max_unsigned_code(candidate[0:3])
elapsed = scale * signed_difference(now[i], phase_time[i])
if elapsed < config[0x10]:
    return 0
result = candidate[i]
clear(candidate[0:3], working_word[0:3], baseline_flag[0:3])
return result
```

For example, candidate codes `[8, 9, 9]` select lane 1. With nominal scale 25, differences `[50, 15, 20]` return zero without clearing, although lane 2 is ready; `[50, 16, 20]` pass at equality and return 9. These examples verify local array behavior only.

This inner choice does not contradict the [outer gesture filter](capsensor.md). At `0x0c10dcb8` that outer scan initializes a result word. After an inner call, its table at `0x0c10de68` can accept the returned code and write it into that same word at `0x0c10df38`. The outer scan continues, so a later accepted result replaces an earlier one without comparing their values. At `0x0c10de42` the final low byte is written to the output record.

## Checked file spans

**150 bytes** in seven disjoint half-open spans: finalizer pointers `[0x0f39a4,0x0f39b8)`, branch offsets `[0x0f53c2,0x0f5418)`, held-phase pointers `[0x0f5814,0x0f5828)`, phase-exit pointers `[0x0f5b44,0x0f5b4c)`, release pointers `[0x0f5c9c,0x0f5ca4)` and four configuration halfwords `[0x2074dc,0x2074e0)` and `[0x2074e8,0x2074ec)`. None includes neighboring padding or already typed configuration data.

Reproduce with `python3 -B analysis/verify_capsensor_gesture_timing.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_capsensor_gesture_timing.py) pins the image and verifies instruction witnesses, all table destinations, exact sourced fields and finite arithmetic examples without executing firmware.
