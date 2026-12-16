# Sensor FIR: one profiler interval per invocation

English | [Русский](sensor-fir-stream-profiler.ru.md) · [Capture callbacks](sensor-callbacks.md) · [Common profiler](sensor-dsp-reporting.md)

The local `FIR_LMS` wrapper allows more than one 240-sample block in an ordinary process invocation, but brackets the whole invocation with **one** profiler pre/post pair. The record's configured frame duration is not recomputed from that invocation's sample count. This is static control flow in stock **1.1.0.90**, not an observed invocation cadence or latency.

## The locally saved setup

Open `0x00548c54` loads private setup base `0x20313218` and copies 32 bytes with two groups of four words. The saved unsigned rate at offset +0 and saved unsigned frame length at +8 feed `0x00548c8e..0x00548ca8`: an integer multiply by 1,000, separate conversions to binary32, then binary32 division. For nominal positive inputs the result is the configured frame duration in milliseconds.

Call `0x00548cb8` passes the `FIR_LMS` key, that duration, binary32 3,000, and the supplied integer frequency field `0x60` to common start `0x005492ec`. The start branch at `0x00549380..0x005493ac` takes separately rounded binary32 division and multiplication before truncation, saves report parameter N at +0x18 and configured duration in whole microseconds at +0x04, and keeps the supplied field at +0x20. It is not a measured frequency. Close `0x00548c3e` calls `0x0054941c` with the same key.

| Synthetic saved rate and length | Binary32 frame-ms word | N | Stored microseconds |
| --- | --- | ---: | ---: |
| 32,000 and 240 | `0x40f00000` | 400 | 7,500 |
| 44,100 and 128 | `0x4039c278` | 1,033 | 2,902 |

## A block is not a post

The process wrapper at `0x00548b28` keeps its third argument as a scalar sample count. The reciprocal multiply and high-word shift at `0x00548b30..0x00548b42` give the quotient by 240; `0x00548b50` subtracts 240 times that quotient to establish a complete-block case. The multiplier `0x88888889` satisfies `240*M = 2^39 + 112`. For an unsigned 32-bit sample count, the added fractional quotient error is smaller than 1/240, so it cannot change the integer quotient.

Pre `0x00548b46` runs once before the ordinary block loop. The loop calls the block worker at `0x00548bca`, then increments the block index and advances the lane-relative byte offset by 960. The last iteration branches to the common post at `0x00548b5e`. A zero-length invocation takes the same post without calling the block worker. It returns zero; a nonempty ordinary invocation returns the last worker result from `0x00548bd4` through `0x00548b70`, not a sum or count.

```text
on an ordinary complete-block visit:
    pre("FIR_LMS")
    status = 0
    for block in 0 .. (sample_count / 240) - 1:
        status = process_block(960 * block)
    post("FIR_LMS")
    return status
```

A synthetic 480-sample invocation therefore processes offsets 0 and 960 but produces one post, not two. With the synthetic 32,000/240 setup above and repeated matched pre/post visits, the common profiler's N=400 window includes 401 posts, regardless of how many ordinary blocks each such visit processed. Its estimate uses the configured 7,500 µs divisor, not a measured or per-invocation duration. Zero-length cases are control-flow examples only.

## Checked file spans

| Half-open unpacked range | Directly used data |
| --- | --- |
| `[0x1d1a90,0x1d1a98)` | Process reciprocal and common profiler key pointer |
| `[0x1d1af0,0x1d1af4)` | Close key pointer |
| `[0x1d1b8c,0x1d1ba4)` | Private setup pointer, open label and formats, report-duration word and start key pointer |

The [verifier](../analysis/verify_sensor_fir_stream_profiler.py) checks the pinned image and the exact instruction, literal and synthetic arithmetic evidence. Only these 36 bytes are newly typed. The bounded walker stops at `0x00548be2` and `0x00548be6` into the already established terminal targets `0x00543298` and `0x0054280c`. This removes the 22 false fallthrough candidates in `[0x1d1a8a,0x1d1aa0)` and adds no entry roots. That whole removed span is not classified as data by this study. No firmware was executed.
