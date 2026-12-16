# Main XIP: playback timer and AudioFlinger worker names

English | [Русский](xip-voice-dsp-labels.ru.md) · [Byte evidence](byte-evidence.md) · [Stream lifecycle](stream-lifecycle.md) · [RTOS threads](rtos-threads.md)

This pass types **253 bytes and nine names** in the unpacked **1.1.0.90** image. Every string is carried by a checked timer or thread descriptor with an actual constructor call. File ranges are half-open and include final NULs and confirmed internal alignment, but not trailing alignment.

| Unpacked file range | Bytes | Referenced data |
| --- | ---: | --- |
| `0x1a4514..0x1a4556` | 66 | Slot 2 delayed-play and restart-check timer names. |
| `0x1a4638..0x1a467a` | 66 | Equivalent pair for slot 1. |
| `0x1a46dc..0x1a471e` | 66 | Equivalent pair for slot 0. |
| `0x1a5844..0x1a5866` | 34 | `audio_flinger_cap` and `audio_flinger` thread names. |
| `0x1a58e4..0x1a58f9` | 21 | `APP_MULTIPOINT_TIMER`, the local playback timing-window timer. |

See also: [Media startup labels](xip-media-init-labels.md).

See also: [AudioFlinger objects and operation names](xip-audioflinger-records.md).

## Separate playback timers

The text pairs appear in descending slot order in the image. Each pair names `APP_A2DP_DELAY_PLAY_A2DP_TIMERn` and `APP_CHECK_A2DP_RESTERAMING_TIMERn`; the spelling `RESTERAMING` is literal. Their descriptors use one shared callback per timer kind, with the corresponding local device record passed as the callback argument. The resulting handles go to record +`0x160` and +`0x158` respectively. The **2,000** and **3,000** timer arguments belong to different conditional actions, not two measured streaming delays or two modes of a single timer.

The separate `APP_MULTIPOINT_TIMER` descriptor at file `0x20bd30` is used at `0x0c1a982c`. The start path sets byte `0x2013bf98` and requests **1,500** timer ticks at `0x0c1a9820`; the callback at `0x0c1a785c` only clears the byte. This is a timing flag, not a command to switch playback after 1.5 seconds. See [the multipoint timing calculation and configuration gate](multipoint.md).

## Two PCM workers, one signal-bit convention

When the respective handle is zero, calls at `0x0c1a4a54` and `0x0c1a4a30` request creation of the capture and general flinger threads, with priorities 40 and 48 respectively and a `0x2800`-byte stack each. The returned handles are stored separately at `0x20136d18` and `0x20136d1c`.

- **Consumer:** After signal-wait status 8, both workers scan signal bits 0–9. A set bit with index `k` passes stream index `k >> 1` and direction `k & 1` to the same worker `0x0c1a57e4` (calls at `0x0c1a5b5a` and `0x0c1a5b1e`). The thread name does not hardcode the direction inside this bit decoder.
- **Producer:** Stream-open paths reference two distinct Thumb completion callbacks. The one at `0x0c1a475c` signals bit `2 × slot + 1` to the capture thread; the one at `0x0c1a47d8` signals bit `2 × slot` to the general thread, both via the same signal-set wrapper. This establishes the checked local split, not ten simultaneously active streams or evidence of DMA transfers observed on a device.

Run `python3 -B analysis/verify_xip_voice_dsp_labels.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_voice_dsp_labels.py) validates the digest, text boundaries, descriptor use, timer arguments and the producer/consumer signal relationships. It does not execute the firmware or access a device.
