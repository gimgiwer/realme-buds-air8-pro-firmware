# Main XIP: debounce timer and PCM diagnostic strings

English | [Русский](xip-timer-audio-labels.ru.md) · [Byte evidence](byte-evidence.md) · [Key dispatch](key-dispatch.md) · [Voice audio](voice-audio.md)

This pass types **822 bytes in five ranges** in the unpacked **1.1.0.90** image. Every one of the 20 strings has a verified instruction that loads its address. File ranges are half-open and include the last NUL and confirmed internal alignment. The text is diagnostic data, not a set of registered event names or a report of what happened on a device.

| Unpacked file range | Bytes | Referenced data |
| --- | ---: | --- |
| `0x1a6394..0x1a6516` | 386 | Eight hardware-timer diagnostics: interrupt, start, allocation and stop paths. |
| `0x1a6714..0x1a6737` | 35 | Key-debounce allocation diagnostic. |
| `0x1a76cc..0x1a774f` | 131 | Two Opus wrapper names and their error formats. |
| `0x1a79e4..0x1a7a77` | 147 | Dynamic EQ and spatial PCM diagnostics. |
| `0x1a7aa4..0x1a7b1f` | 123 | Three CP slot-0 frame-reblocking formats. |

See also: [XIP media worker labels](xip-media-worker-labels.md).

## One shared timer pool, one debounce handle

- **Timer pool.** The main initialization call at `0x0c094944` reaches `0x0c094c90`. Fourteen links with a **20-byte stride** starting at `0x200d831c` connect **15 records**. The store at `0x0c094cb8` terminates the last record's next pointer. The free-list head at base +`0x12c` starts at the first record; active and fired heads at +`0x130` and +`0x134` start null. These are shared driver records, not 15 key timers.
- **Allocation.** At `0x0c094cdc` the allocator removes the first free record. The empty-list path returns null without entering the invalid-state diagnostic at `0x0c094d18`. Successful allocation stores the callback and its argument at record +`0x0c` and +`0x10`. The timer driver's eight formats distinguish interrupt, start, allocation and stop checks. They name error paths, not ordinary timer events.
- **Debounce.** Setup at `0x0c096820` selects the startup Thumb callback `0x0c09667d` or the normal callback `0x0c096329` and stores the result of allocation into the same handle at `0x200d85f8`. At `0x0c0966b0` the startup callback passes that handle and the normal callback to the setter `0x0c094da0`; it does not allocate another timer on this handover. The setup checks the handle at `0x0c0968bc`; only a null handle leads to the text at `0x0c0968d4`. This is not a timer registration name and does not identify a capacitive gesture.

## Distinct local audio diagnostics

- **Two Opus wrappers.** `opus_encoder_run_no_head` and `opus_encoder_run_with_head` label separate local wrappers. They call the same encoder `0x0c0b8f30` from `0x0c0b3fce` and `0x0c0b4032`. The header variant advances the output pointer by eight bytes before encoding, writes the local prefix and adds eight to the returned byte count. The other wrapper leaves the encoder output unprefixed at this step. The names distinguish wrapper behavior, not all framing at later layers.
- **Dynamic EQ versus spatial.** `dynamic_eq_process` is used at `0x0c0deede` with the bit-width diagnostic. It is not the name of the separate stereo AP+CP diagnostic at `0x0c0df49c`. Both names concern local PCM processing, not negotiated wireless formats. See [dynamic EQ](xip-audio-tail.md) and [spatial audio](spatial-audio.md).
- **CP frame adapter.** CP instructions at `0x002098ce`, `0x002098d8` and `0x00209948` use the three reblocking formats. The capture length diagnostic includes a channel-count term; the playback format does not. These are checks in the [call PCM frame adapter](cp0-tail.md), not observations of over-the-air framing or a failed call.

Run `python3 -B analysis/verify_xip_timer_audio_labels.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_timer_audio_labels.py) validates the digest, text and boundaries, literal readers, timer pool geometry, callback handover and the selected audio call sites. It does not execute the image or play audio.
