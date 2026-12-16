# Capacitive sensing: channels, gestures and wear (1.1.0.90)

English | [Русский](capsensor.ru.md) · [Firmware analysis](firmware-analysis.md) · [Case input](peripherals.md)

The normal sensor thread splits **seven sample slots into three for gestures and four for wear**. It reports gesture codes and wear changes through the same callback, but only the wear path suppresses repeated values at that point. The numbers 5 and 8 in the calibration code are **not** tap or wear thresholds.

Static analysis of the [unpacked image](firmware-analysis.md) only. Instruction addresses use the Thumb XIP alias (file offset + `0x0c018000`); data pointers use the flash alias (offset + `0x2c018000`) or RAM. Event numbers below are decimal unless prefixed with `0x`. Slot numbers are software indices, not a physical electrode diagram.

See also: [Wear and media controls](wear-behavior.md).

See also: [Local case or wear state transition](case-and-wear-transition.md).

See also: [Capacitive gesture timing and candidate selection](capsensor-gesture-timing.md).

See also: [Wear detection: reference updates and moving averages](capsensor-wear-working-differences.md).

See also: [Case, dock and wear: local event debounce](xip-bud-debounce-timer.md).

## From register reads to seven records

- The call at `0x0c0fd814` reaches `0x0c0feda0`, which registers callback `0x0c0fec99` through `0x0c10b8ac` in RAM at `0x20102100`. It then reaches `0x0c10b8e4`, which creates the thread only if the handle at `0x20102104` is null. The descriptor at `0x2c21f444` contains entry pointer `0x0c10b725`, name `capsensor_thread`, stack `0x20102108`, size `0x800`, priority 40.
- Initialization at `0x0c10f980` fills a structure at `0x20103124` with byte 6 (7 minus 1), byte 1, halfword 17 and byte `0x7f`, then calls `0x0c10e470`. The count getter `0x0c10f924` returns 7.
- The loop at `0x0c10f69a` calls `0x0c10e864` for each record. At offset +0 it stores `reg43 & 7`; at +`0x10` it stores `(reg44 << 4) | ((reg43 >> 4) & 15)`. Here reg43 and reg44 mean the halfwords read from register IDs `0x43` and `0x44`. The stride is 36 bytes. The buffer starts at `0x20102004`; the copy helper at `0x0c10b900` uses exactly `0xfc` bytes (7 × 36).
- At `0x0c10e938` the code orders the ID/value pairs by ascending ID. At `0x0c10f6e4` it adds `0x4cccc` to each +`0x10` word. A later reading of this buffer is therefore not necessarily the original register value.

## Calibration is a separate state machine

The entry is **`0x0c10f450`**. The previously quoted `0x0c10f4e0` is inside the 32-bit instruction starting at `0x0c10f4de`. The loop advances a sample pointer by 36 bytes and a separate calibration record by 48. State bytes start at `0x200cd9dc`, counters at `0x20103104`.

States 1 and 2 (`0x0c10f4da` and `0x0c10f534`) use the unsigned word at offset `0x10` of the current sample. The literal at `0x0c10f5dc` is `0x497ffff0`, or 1,048,575.0 in binary32. Both branches require:

```text
5.0 < (float32(word) / 1048575.0) * 10.0 < 8.0
```

For integer input this accepts **524,288 through 838,859**. At 838,860 the scaled value is exactly 8.0 and fails. Both out-of-range branches reference the SDM initialization diagnostic at `0x2c1c19e4`. On the successful path the state sequence is **1 → 3 → 2 → 4 → 0**. States 3 and 4 increment a per-slot counter and advance when it exceeds 9 (`0x0c10f5a6`, `0x0c10f4c0`). This is a count of visits, not a measured duration.

## Two classifiers, one callback

The thread reads through `0x0c10f9b8`. A result of 1 causes one retry after a delay request of 11 ticks (`0x0c10b830`); only result 3 reaches classification. The gate at `0x0c082a90` returns 1 in this build. The gesture pass runs first and then falls through to the wear pass, even if the gesture pass has already called the callback.

| | Gesture pass | Wear pass |
| --- | --- | --- |
| Setup | `0x0c10d004` copies **[6, 3, 2]** from `0x2c21f4d8` to `0x20102f64`. | `0x0c10bb70` swaps the two halfwords of **[4, 0, 5, 1]** at `0x2c21f4f0`, giving **[5, 1, 4, 0]** at `0x200cd9c8`. |
| Processing | `0x0c10dcac` selects three inputs at `0x0c10dd5a` and passes candidates to `0x0c10d1c0`. | `0x0c10beb4` computes two differences, **slot 4 − slot 5** and **slot 0 − slot 1**, at `0x0c10bf64..0x0c10bf9a` when byte `0x200cd9ac` is zero. |
| Delivery | `0x0c10b862..0x0c10b87c` caches the byte at `0x20102908` and calls the registered callback for any nonzero code. | `0x0c10b7ea..0x0c10b7fe` ignores zero and the last nonzero code at `0x20102909`. Zero does **not** clear the cache. |

The gesture table at `0x0c10de68` has 52 entries. Only codes **1, 4, 6–12, 21–22, 41–52** select the store at `0x0c10df38`. Others skip it. In the outer scan the last accepted return value wins: each store at `0x0c10df38` overwrites the same result slot. The inner three-lane finalizer instead selects the highest saved code before checking its timing condition. This filter specifically excludes 23 and 24. The wear code, by contrast, writes 23 at `0x0c10cf12` and 24 at `0x0c10c9fc`, among other sites.

One path to 24 starts at `0x0c10c9c6` when the candidate is 23. It first adds the two working values and compares `abs(A + B)` with **5,500** (configuration +`0x14`). It does not add their individual magnitudes. Below that threshold it increments `0x20102f74`; otherwise it resets that counter. At **12** (configuration +`0x18`) the code emits 24 and clears the counter. This is not a universal delay: `0x0c10c6c6` can also change 23 to 24.

## What the application actually receives

The callback at `0x0c0fec98` returns before dispatch when either the [case state](peripherals.md) or the byte at `0x2011509c` is nonzero. Its jump table at `0x0c0fecd0` covers codes 6–24. Codes 7 and 12–20 return immediately. Codes 6, 9 and 10 can take the same conditional route as 8 when `0x200d5d25` is set. Without that override:

| Sensor code | Application path |
| --- | --- |
| 6, 8–11, 21, 22 | `0x0c0811b0` can post event 15 with the code as payload after further checks. Code 8 has its own guard at `0x0c0fed1c`. Codes 21 and 22 also store 1 and 2 respectively at `0x200e048e`. |
| 23 | `0x0c0fed4a` posts event 13 via `0x0c08103c`, then calls `0x0c081fe4(1)`. The event handler at `0x0c0810c8` accepts prior states 0, 2 or 6 at `0x200d2e8c`, writes 5 there and calls `0x0c077b00(4)`. |
| 24 | `0x0c0fed3c` posts event 14 via `0x0c081158`, then calls `0x0c081fe4(0)`. The handler at `0x0c0808d8` accepts prior states 0 or 5, calls `0x0c080848`, writes 6 and calls `0x0c077b00(3)`. |

The setter writes `0x200ce663`. The state-name table at `0x2c21f7d4` labels 4 as `OUT_BOX_WEARED` and 3 as `OUT_BOX`. This supports **23 = put on, 24 = take off**. Those are not the separate UI labels `WEAR_UP` and `WEAR_DOWN`, whose keys are 21 and 22 at `0x2c21f810` and `0x2c21f818`. Matching numeric IDs across these tables would mislabel gestures. The [gesture settings audit](gesture-settings.md) follows gesture payloads 21 and 22 to the volume-up and volume-down branches, and traces the stock tap assignments separately. Physical swipe direction is not established by this code.

## What the factory label cannot prove

The `IRDEBUG` row at `0x2c21c768` points to `0x0c0f15ad`. Its instruction at `0x0c0f15ac` branches to the same reply routine (`0x0c0f1280`) as the adjacent `CHTOU` entry. One text branch supplies a literal zero to the formatter and returns **1** after the callback. A binary branch writes a zero payload byte and returns **0**. A canned value in a factory reply is not a sensor measurement, a universal function return value, or proof that no IR hardware or driver exists.

## Reproduce

Run `python3 analysis/verify_capsensor.py unpacked.bin`. It checks the known digest, seven slots, four calibration boundaries, and the gesture/wear dispatch tables without executing firmware.
