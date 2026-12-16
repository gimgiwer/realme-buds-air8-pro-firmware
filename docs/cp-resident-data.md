# Resident CP: Elevoc audio timing diagnostics

English | [Русский](cp-resident-data.ru.md) · [Slot-0 Elevoc code](cp0-code.md)

In firmware **1.1.0.90**, a resident CP callback measures the duration of a call into the Elevoc call-audio processor. This pass proves one additional resident entry and **40 bytes of literals**. The previously mapped overlay descriptor, profiling counters and strings in [CP slot-0 data](cp-model-map.md) are used as cross-references; they are not new annotations.

## What the timer measures

The descriptor already known at file `0x050400` carries Thumb pointer `0x00200a4d`. The resulting resident instruction entry is `0x00200a4c` at file `0x01db14`. Its callback reads the RAM1 fast counter at `0x00200a50`, calls the Elevoc work wrapper `0x002b2fe0` at `0x00200a56`, then reads the same counter again at `0x00200a5a`. It subtracts the first result from the second at `0x00200a62`. The wrapper's ordinary work call uses vtable offset +0x0c at `0x002b2ff0..0x002b2ff4`, identified as `co_process`, not the separate `process` entry. The measured interval ends **before** the statistical updates and logging. It does not represent time from microphone to speaker, Bluetooth latency, or the duration of one radio frame.

## Report interval and clock conversion

- **195 profiled invocations after a reset.** At `0x00200a86..0x00200aa0`, the callback increments the count and tests an unsigned expression: `(0xeafeafeb × count + 0x00a80a80) mod 2^32 ≤ 0x01501500`. The multiplier is the inverse of 195 modulo `2^32`. Starting at count zero, none of 1 through 194 pass; 195 is the first passing value. The report emits maximum and minimum, then clears the count at `0x00200b20`. The work wrapper can return without calling the algorithm, and this callback does not gate counting on its return code. This is a count of **profiling callback entries**, not verified frames, elapsed time or number of successful algorithm calls.
- **Ticks and integer microseconds.** The report paths at `0x00200ac2..0x00200ade` and `0x00200af0..0x00200b04` obtain a nominal counter frequency `F` from `0x002b6e88`. They derive a divisor `((F >> 5) × 0x0a7c5ac5) >> 39` using the high word of a 64-bit multiplication, then divide ten times the tick count by it. The [initial clock data](ram1-audio.md) supply 24 MHz before the getter's divide by four, so `F` starts at 6 MHz and the divisor is 60. Thus the logged integer microseconds for ordinary non-overflowing tick counts at that initial setting equal `floor(ticks/6)`. These are static conversion rules, not a measured clock rate or latency.

## Exact resident data spans

All ranges are half-open in the unpacked image. Each annotated word has a verified PC-relative load.

| Unpacked range | Bytes | Confirmed use |
| --- | ---: | --- |
| `[0x01dbec, 0x01dc04)` | 24 | Four pointers to statistical state and two report-cadence constants |
| `[0x01dc0c, 0x01dc1c)` | 16 | Two report-format pointers, a logging pointer and the conversion multiplier |

The new root contains 216 instruction-candidate bytes and raises the conservative resident walk from 988 to **1,204**; the two data spans do not overlap its code candidates. The two intervening words are outside the profiling scope. No part of the 104-byte CP initialized-data range `[0x01dc40, 0x01dca8)` is classified as audio by this pass.

**Reproduce:** `python3 analysis/verify_cp_resident_data.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_cp_resident_data.py) validates the known bytes and checks the cadence and clock arithmetic without running firmware.
