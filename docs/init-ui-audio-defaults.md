# Initialized battery, audio-interval and gesture state

English | [Русский](init-ui-audio-defaults.ru.md) · [Initialized data map](init-data-map.md) · [Battery reporting](battery-reporting.md) · [Gesture settings](gesture-settings.md)

Five exact spans identify **11 bytes** of stored main initialized data in firmware **1.1.0.90**. The assigned interval is `0x23e254..0x23e6d4`. Endpoints are exclusive, and RAM locations map as `file = 0x23e104 + (RAM − 0x200c8180)`. These defaults are not device RAM readbacks. Unverified gaps and alignment bytes are not annotated.

| File span | RAM start | Initial contents and meaning |
| --- | --- | --- |
| `0x23e298..0x23e29a` | `0x200c8314` | Two bytes, both 255: battery history anchor level and previous mapped level. |
| `0x23e29c..0x23e2a0` | `0x200c8318` | 32-bit previous coarse battery timestamp, initially 255. |
| `0x23e2a0..0x23e2a1` | `0x200c831c` | A2DP interval bucket, initially 255 (unset). |
| `0x23e2b8..0x23e2b9` | `0x200c8334` | Call-audio interval bucket, initially 255 (unset). |
| `0x23e2c0..0x23e2c3` | `0x200c833c` | Three gesture state bytes, initially 1, 1, 1. |

See also: [Initial sound and UI state](init-sound-state.md).

## Battery change history is not the gauge

The history routine at `0x0c08909c` obtains the mapped battery level through `0x0c07b9a8`, which reads the stored gauge and tail-calls the reporting conversion at `0x0c076084`. The current value therefore uses the reporting scale, not a raw ADC or NTC sample. An unchanged value returns without updating the fields. If the previous-level byte equals 255, the first-update branch at `0x0c089172..0x0c08917c` writes the current level into both bytes and writes the current time into the 32-bit field without taking a delta from the stored 255. The word value 255 is not a timeout.

At `0x0c0890a8..0x0c0890c0` the routine reads system ticks, applies the [rounded milliseconds conversion](ram1-audio.md) at `0x002b7344` through a veneer, and divides the result by 1,000. The resulting time is coarse seconds on that software timebase. For one downward branch (anchor and previous level both above the new level, and the anchor at most 25 points above), `0x0c08918c..0x0c08919e` stores the low 16 bits of the time difference at index `anchor − current − 1` in the history at `0x200d2f64`. That direct-bin branch skips the 1,800 comparison. The separate [sliding-history path](battery-level-state.md) sums 25 halfwords at `0x0c08911c..0x0c089130` and uses the extra helper when the sum is at most 1,800. Those are internal timing-history bins and a comparison, not a fixed 30-minute battery sampling interval or an estimate of wear.

## Playback and call timing keep separate sentinel bytes

The checked playback start and teardown paths call `0x0c08598c` and `0x0c0859e4` through `0x0c1a88ae` and `0x0c1a8c5a`. Start sets its byte to 255. Between them, the guarded local callback at `0x0c085a68` (callsite `0x0c102f7a`) reads time in milliseconds and records the bucket of the gap between its preceding and current timestamp. The comparisons at `0x0c085a80..0x0c085ae4` distinguish **≤15,000**, **15,001–30,000**, **30,001–60,000**, **60,001–120,000**, and **>120,000** ms in that order. Without a prior timestamp it keeps the unset value and establishes the baseline.

The checked call setup and teardown at `0x0c1a9790` and `0x0c1a938a` use the separate state at `0x200c8334`. Its setter at `0x0c085be4` has callers in the call-audio code at `0x0c100cfe` and `0x0c100f0c`. With a preceding timestamp, the comparisons at `0x0c085c24..0x0c085c34` distinguish **≤15,000**, **15,001–30,000**, and **>30,000** ms. The teardown reads on both paths test for 255 before indexing the corresponding halfword counters. These values classify consecutive guarded callback intervals; they are not Bluetooth audio delay, codec frame duration, or entire session length. See [the call audio frame analysis](call-audio.md).

## Three bytes gate an alternate gesture path

The function at `0x0c089eec` returns 1 when **any** of the three bytes is zero; when all three are nonzero it returns 0. A normal copy at `0x0c089eda..0x0c089ee2` updates the three bytes as a halfword followed by one byte. Their initial values therefore make the predicate false, but it can change later. Gesture dispatch calls this predicate at `0x0c08281c`; when false it skips the alternate branch. When true, the alternate branch still requires other state checks and event 9 at `0x0c082830..0x0c082836`. The three bytes do not themselves identify three gestures, three electrodes, or individually named user settings. The following fourth byte is outside this span and already documented separately.

Reproduce with `python3 -B analysis/verify_init_ui_audio_defaults.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_init_ui_audio_defaults.py) verifies the sample digest, field widths and the cited static controls without executing firmware.
