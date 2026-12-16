# A2DP stream lifecycle and delayed playback

[Русский](stream-lifecycle.ru.md) · [Codec and CP setup](cp-audio.md) · [Multipoint](multipoint.md) · [RTX tick configuration](rtos-threads.md)

In **1.1.0.90**, delaying playback selection, checking whether a stream has restarted, and starting the local audio output are separate operations. The two timers below are conditional. Neither value measures A2DP audio latency.

See also: [PCM: nominal half-buffer period and counter comparison](xip-stream-half-buffer-timing.md).

## Two timers per device record

The getter at `0x0c14e750` returns one of three records at `0x2011e054 + 0x170 × slot`. The timer factory takes the record as callback argument. File offsets point into the **unpacked** image; callback addresses have the Thumb bit cleared.

| Timer name in image | Descriptor offsets for slots 0 / 1 / 2 | Shared callback | Handle in each device record |
| --- | --- | --- | --- |
| `APP_A2DP_DELAY_PLAY_A2DP_TIMER{0,1,2}` | `0x209c98 / 0x209cac / 0x209cc0` | `0x0c1a2cf0` | +0x160 |
| `APP_CHECK_A2DP_RESTERAMING_TIMER{0,1,2}` | `0x209cd4 / 0x209ce8 / 0x209cfc` | `0x0c1a0ba4` | +0x158 |

The first set of handles is stored at `0x0c14c078` / `0x0c14c0e0` / `0x0c14c00e` and the second at `0x0c14c06c` / `0x0c14c0d4` / `0x0c14c000`. The spelling `RESTERAMING` is literal.

- **Delayed play, 2,000 ticks:** In one selection path, global byte +0x50e must be nonzero, and the active slot at +0x453 must be neither 0xff nor the requested slot. The comparison at `0x0c1a1fec` then branches to `0x0c1a2826`, which passes 2,000 to `0x0c1a1d50`. That helper uses handle +0x160 and stops it first if already running. A separate path tests and cancels this handle at `0x0c1a24b8..0x0c1a24c4` / `0x0c1a283a..0x0c1a283e`.
- **Expiry does not directly start DMA:** The delayed callback requires both device bytes +0x4c and +0x4d to be nonzero. It also requires bit 0 of byte +0x7d in the object returned by `0x0c179394`, or device byte +0x94 to equal 1 (`0x0c1a2d0c..0x0c1a2d1c`). It clears +0x131, sets +0x12f to 1, and resumes playback selection via `0x0c1a2d46` → `0x0c1a1a04`. Returning from the timer need not mean playback began.
- **Restart check, 3,000 ticks:** The path at `0x0c1a1cd4..0x0c1a1ce6` starts the other timer only when +0x4d is still clear. Its callback again requires +0x4d to be clear and checks a pending selection record before submitting a request. It is not a longer setting of the delayed-play timer.

Both timer helpers reach the start wrapper at `0x0c1ad398`; the RTX configuration has a 1,000 Hz tick. These intervals are nominally 2 and 3 seconds, excluding dispatch time. They are not hold times applied to every stream or to each decoded buffer.

## Local output: open, start, stop, close

One music path opens stream 0, direction 0, at `0x0c1a8968` with a playback callback at `0x0035f1c0` (Thumb pointer in the config at `0x0c1a8920`). It starts the matching stream at `0x0c1a8afc`. The end path stops it at `0x0c1a8bd2` and closes it at `0x0c1a8c18`. These calls are respectively `af_stream_open`, `af_stream_start`, `af_stream_stop` and `af_stream_close`.

The low-level status at record offset +2 follows **1 → 3 → 7 → 3 → 1** on the successful internal-codec path. Open requires 1 and sets bit 1 (`0x0c1a4e34` / `0x0c1a4f96`); start requires 3 and sets bit 2 (`0x0c1a52b8` / `0x0c1a535a`). Stop tests 7 and clears bit 2 (`0x0c1a54d8` / `0x0c1a5514`); close tests 3 and clears bit 1 (`0x0c1a560a` / `0x0c1a56b8`). These audio-driver flags are separate from Bluetooth device-slot selection and do not prove audio reached the speaker.

**Check:** `python3 analysis/verify_stream_lifecycle.py unpacked.bin` (Capstone 5). It compares timer records, start and cancel calls, expiry guards, and stream state instructions without executing firmware.
