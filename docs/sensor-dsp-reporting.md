# Sensor DSP stream profiling and report arithmetic

English | [Русский](sensor-dsp-reporting.ru.md) · [Runtime entry points](sensor0-runtime.md#stream-profiler-and-nominal-runtime-roots)

The sensor stream profiler estimates MCPS once per post from a pre/post timer delta, a clock divisor and a frequency in whole MHz. The divisor in the estimate uses the configured frame duration, even when a single call processes several blocks. Its reported “avg” uses a window of **N+1 posts but divides their sum by N**. It is not a direct cycle count, a latency measurement or an ordinary mean of the values that fed the report.

See also: [Sensor FIR: one timing sample per invocation](sensor-fir-stream-profiler.md).

## Stream record and cadence

The existing [runtime trace](sensor0-runtime.md) identifies five 40-byte records starting at `0x20313298`. Start `0x005492ec` searches by name and can reuse a matching record or take one marked with the literal name `NULL`. For the ordinary positive-duration path it stores the frame duration as `trunc_u32(1000.0f × frame_ms)` at +0x04 and N as `trunc_u32(report_ms / frame_ms)` at +0x18. It also clears the window counters and saves the frequency argument at +0x20. A stop at `0x0054941c` replaces the name of the matched record with the free marker; it is not the reporting reset.

| Offset | Field used here |
| --- | --- |
| +0x00, +0x04 | Name pointer, frame duration in whole microseconds |
| +0x08, +0x0c | Minimum and maximum estimate |
| +0x10, +0x14 | Sum and number of estimates in the current window |
| +0x18, +0x1c | N and cached MHz from the automatic path |
| +0x20, +0x24 | Supplied MHz and last pre timestamp |

Pre `0x00549478` calls the timer reader and stores the result at +0x24. Post `0x005494e4` reads the same timer at `0x005494f4`, before looking up the matching record. The time delta is formed from those two readings, not from the time between reports. A nonzero frequency field at +0x20 supplies the MHz value directly. A zero field takes the path through `0x005444c0` and truncates its return to whole MHz; it stores the result at +0x1c and logs a change when it differs from the previous value. The dynamic estimate is obtained on that path each time, not merely read back from the cache.

## Per-post scalar calculation

The helper `0x00556514` loads the word at `0x20306c10` and shifts it right by two. The post code at `0x00549552..0x00549572` further shifts and uses the reciprocal multiply constant `0x0a7c5ac5`. For an unsigned clock word the resulting divisor is exactly `floor(clock_word / 400000)`. The pinned image initializes it to 24,000,000, giving 60. This is the initialized clock word, not a readback from a running device.

The code first forms `floor(10 × tick_delta / divisor)`, then multiplies by the selected MHz and divides by the frame duration. These are separate integer divisions: the first discards a remainder before multiplication. The automatic frequency path similarly uses `0x431bde83` and a shift to compute `floor(return_value / 1000000)`. For the nominal clock word the first quotient estimates elapsed microseconds; the final quotient is the displayed per-frame MCPS estimate.

## Why the displayed average is different

At `0x00549594..0x005495ac`, post adds the current estimate to the sum and writes count+1, but the branch tests the **old** count against N. The report at `0x005495e0` divides the already updated sum by N. The reset at `0x00549602..0x00549610` restores the minimum seed `0x7fffffff` and zeroes maximum, sum and count. It does not change N or the timing/frequency fields. Thus each ordinary window starting at zero includes N+1 posts, regardless of the reset.

```c
duration_us = trunc_u32(1000.0f * frame_ms);
N = trunc_u32(report_ms / frame_ms);

// One post after a matching pre; valid positive divisors, no wrap.
ticks = post_tick - record.pre_tick;
D = clock_word / 400000u;
elapsed_us = (10u * ticks) / D;
v = (frequency_M * elapsed_us) / duration_us;

record.min = min(record.min, v);
record.max = max(record.max, v);
record.sum += v;
unsigned old = record.count++;
if (old >= N) {
    report(record.sum / N, record.min, record.max);
    record.min = 0x7fffffffu;
    record.max = record.sum = record.count = 0;
}
```

With a synthetic delta of 1,200 ticks and the initialized divisor 60, the first quotient is 200 µs. A fixed frequency of 48 MHz and frame duration 1,000 µs give estimate 9. With N=3, four equal estimates leave min=max=9 but print “avg” as 12, from 36/3. These values illustrate the integer formula, not a run on the earbuds.

## Data spans

| Half-open unpacked range | Direct reference | Contents |
| --- | --- | --- |
| `[0x1e568c, 0x1e56a8)` | `0x00549374` | New named slot format |
| `[0x1e56e0, 0x1e56ff)` | `0x0054933c` | Reused name format |
| `[0x1e5700, 0x1e571b)` | `0x0054951c` | Unmatched name format |
| `[0x1e571c, 0x1e573e)` | `0x0054961c` | Old and new frequency format |
| `[0x1e5754, 0x1e5791)` | `0x005495fc` | Window report format |
| `[0x1e5794, 0x1e57a9)` | `0x005495f6` | `stream_mcps_run_post` |
| `[0x1e57ac, 0x1e57c0)` | `0x005494a6` | `stream_mcps_run_pre` |
| `[0x1e57c0, 0x1e57d1)` | `0x00549440` | `stream_mcps_stop` |
| `[0x1e57d4, 0x1e57e6)` | `0x0054933a` | `stream_mcps_start` |
| `[0x1e7770, 0x1e7774)` | `0x00556514..0x00556518` | Initialized timer-clock word |

The ten ranges add **261 typed bytes**; the runtime document's existing pointer pools are not counted again. Run `python3 -B analysis/verify_sensor_dsp_reporting.py unpacked.bin` (Capstone 5). It checks the pinned image and synthetic arithmetic without running firmware.
