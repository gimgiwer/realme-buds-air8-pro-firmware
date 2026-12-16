# Sensor PCM callbacks: sample counts and profile inputs

English | [Русский](sensor-stream-pcm-contract.ru.md) · [Callback registration](sensor0-runtime.md#audio-callbacks-resolved-by-user-id) · [Profiler arithmetic](sensor-dsp-reporting.md)

The local Sensor callbacks named `CALL_TX`, `CALL_RX` and `AUDIO_RX` in stock **1.1.0.90** keep separate stream setup records, then process the first input lane. Their third process argument is a **scalar sample count**, not a byte length. The 32-bit transmit branch halves signed words with an arithmetic shift; the two receive branches do not. None of these facts establishes an active Bluetooth codec, bit depth or physical microphone route.

## Three private setup records

Each open routine copies **32 bytes** of incoming setup with two consecutive four-word copies. The destination addresses are adjacent but distinct. Byte width comes from the saved 32-bit word at setup offset `+4`; the frame-duration calculation instead uses the supplied rate at `+0` and frame length at `+8`. A diagnostic that prints other setup fields does not make them extra input lanes in the process routine.

| Key | Local open | Saved setup base | Local process |
|---|---|---|---|
| `CALL_TX` | `0x00548d1c` | `0x20313238` | `0x00548ec8` |
| `CALL_RX` | `0x00548dd4` | `0x20313258` | `0x00548f40` |
| `AUDIO_RX` | `0x00549014` | `0x20313278` | `0x005490e4` |

The copy witnesses are `0x00548d28..0x00548d3a`, `0x00548de0..0x00548df2` and `0x00549020..0x00549032`. The process routines read the corresponding context directly, not the most recently opened context from another key. This trace does not cover configuration commands or unopened-stream behavior.

## Exact copy orders and result

All three routines use the first pointer word of the lane array. Their loops compare a counter incremented by **1** against the passed sample count. A width of 2 advances the source and destination by 2 bytes at each iteration; a width of 4 advances them by 4 bytes. The halfword paths load a signed halfword and store its low 16 bits unchanged. The word paths for `CALL_RX` and `AUDIO_RX` preserve the complete 32-bit words. Only `CALL_TX` has `ASRS #1` at `0x00548efe` between load and store in the word loop `0x00548ef6..0x00548f06`.

```text
if count != 0 and width in (2, 4):
    for i in 0..count-1:
        x = input_lane_0[i]
        output[i] = arithmetic_shift_right(x, 1) if key == CALL_TX and width == 4 else x
return 0
```

For synthetic source words `[-3,-1,3,5]`, four width-4 transmit outputs are `[-2,-1,1,2]`. This is not signed division rounded toward zero. The same fixture on either receive path gives the original four words. The profiler pre/post calls still bracket a visit where the width is neither 2 nor 4 or the count is zero. Such visits do not write PCM in these loops and return 0 like the copy branches. The return is not a number of produced samples.

## What the open routine supplies to profiling

Each open routine computes `frame_ms` from the saved rate and frame length at `0x00548d58..0x00548d72`, `0x00548e08..0x00548e22` or `0x00549048..0x00549062`. For nominal positive arguments, it forms the integer product `1000*frame_len`, converts that product and the rate separately to binary32 and divides. The common start receives that float, binary32 3000 and the integer `0x60` at `0x00548d82`, `0x00548e32` or `0x00549072`. The integer is the supplied nominal MHz field, stored at the profiler record's `+0x20` in `0x005493ac`, not a measurement of a clock.

For a nominal accepted profiler record, `0x00549380..0x005493a4` takes the rounded binary32 quotient `3000/frame_ms` and product `1000*frame_ms`, then truncates each to an unsigned integer. The outputs are the report-count parameter and stored frame duration in microseconds, respectively. As the separate [profiler report](sensor-dsp-reporting.md) explains, the report-count parameter is **not** the number of increments included in the averaging sum.

| Synthetic saved rate / frame length | Frame-ms word | Report-count parameter | Stored microseconds |
|---|---|---:|---:|
| 16,000 / 240 | `0x41700000` | 200 | 15,000 |
| 32,000 / 240 | `0x40f00000` | 400 | 7,500 |
| 48,000 / 240 | `0x40a00000` | 600 | 5,000 |
| 44,100 / 128 | `0x4039c278` | 1,033 | 2,902 |

These are arithmetic examples, independent of which sample rates or callbacks run on a device.

## Checked file spans

| Half-open unpacked ranges | Bytes | Directly used data |
|---|---:|---|
| `[0x1d1c58,0x1d1c64)`, `[0x1d1c68,0x1d1c74)` | 24 | Transmit open state, labels, display and profile arguments |
| `[0x1d1d08,0x1d1d20)`, `[0x1d1f48,0x1d1f60)` | 48 | Separate receive open literal pools |
| `[0x1d1dd8,0x1d1de0)`, `[0x1d1e4c,0x1d1e54)`, `[0x1d1ff0,0x1d1ff8)` | 24 | Process key and saved setup pointers |
| `[0x1e53cc,0x1e53d4)`, `[0x1e53d4,0x1e53dc)`, `[0x1e5524,0x1e552d)` | 25 | The three profiler keys, with NULs |
| `[0x1e5458,0x1e5478)`, `[0x1e54dc,0x1e54fb)`, `[0x1e5598,0x1e55b9)` | 96 | The three local open labels, with NULs |

This pass adds **217 bytes** and no roots. The neighboring transmit diagnostic omitted between the two spans and the other nearby labels are outside this trace. The [offline checker](../analysis/verify_sensor_stream_pcm_contract.py) checks the pinned image and direct load/copy/count witnesses and reproduces the finite examples without executing firmware.
