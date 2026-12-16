# Main XIP: A2DP focus-abandon and stream-recheck timers

English | [Русский](xip-media-init-labels.ru.md) · [Byte evidence](byte-evidence.md) · [Stream lifecycle](stream-lifecycle.md) · [Multipoint](multipoint.md)

The unpacked **1.1.0.90** image has two more distinct local A2DP timers per device record, besides the already documented delayed-play and restart-check timers. Six names occupy **183 bytes**; the six corresponding descriptors occupy **120 bytes**. Ranges are half-open unpacked file offsets and include each string's final NUL, but no padding.

| Slot | `APP_A2DP_ABANDON_FOCUS_TIMERn` | `APP_A2DP_STREAM_RECHECK_TIMERn` | Descriptor offsets, respectively |
| --- | --- | --- | --- |
| 0 | `0x1a4720..0x1a473e` | `0x1a4740..0x1a475f` | `0x209ba8`, `0x209be4` |
| 1 | `0x1a45d8..0x1a45f6` | `0x1a467c..0x1a469b` | `0x209bbc`, `0x209bf8` |
| 2 | `0x1a4558..0x1a4576` | `0x1a45b8..0x1a45d7` | `0x209bd0`, `0x209c0c` |

The records at `0x209ba8..0x209c20` each contain an odd Thumb callback, a name pointer and three zero words. The constructor `0x0c1accd8` receives the local device record as the callback argument and passes on the Thumb entry. Abandon-focus handles are stored at record +`0x14c`; stream-recheck handles use +`0xa8`. The two sets of names are not alternative labels for one timer.

- **Abandon focus:** The checked start path requires a nonzero handle and signed byte +`0x12c` equal to −1. It stops that handle and starts it again with **8,000 ticks** at `0x0c1a1c52`. The callback at `0x0c1a2c80` repeats the handle and byte checks. It also returns early if global byte +`0x501` and device byte +`0x4d` are both nonzero. On the other path it clears device bytes +`0x131` and +`0x12c`, then calls the local focus routine at `0x0c19f3d8`; it does not directly stop a PCM stream.
- **Stream recheck:** The checked start path sets device byte +`0x9b` to 2, then stops and restarts a nonzero handle with **10,000 ticks** at `0x0c1a1f12`. The timer callback at `0x0c1a0704` tries to post the device record and callback `0x0c1a1360` to the local mailbox with internal type 15. The mailbox consumer calls the stored function at `0x0c1521a4`. In the deferred function's ordinary state-2 branch, the code clears +`0x9b` and only proceeds if the active playback slot is `0xff` (no selection) and the device's streaming byte +`0x4d` is nonzero. The expiry itself does not directly start playback.

The [RTX configuration](rtos-threads.md) uses a 1 kHz tick, so these two checked arguments correspond to nominal intervals of 8 and 10 seconds. Neither is a measured delay, a rule for every stream, or proof that an audio handover took place.

Run `python3 -B analysis/verify_xip_media_init_labels.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_media_init_labels.py) validates the digest, text and descriptor boundaries, constructor calls, timer arguments and the selected local expiry branches. No firmware or device is run.
See also: [Local playback timing callbacks](xip-playback-clock-logic.md).
