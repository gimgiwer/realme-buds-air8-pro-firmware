# A2DP: PCM width, lane selection and quiet-block checks

English | [Русский](codec-pcm.ru.md) · [Codec operations](codec-operations.md) · [Playback gain](audio-gain.md) · [Spatial processing](spatial-audio.md)

In **1.1.0.90** a 24-bit playback buffer can hold **widened 16-bit decoder output**. The MCU also has a pairwise channel selector separate from the codec callbacks. This is static evidence about intermediate PCM, not a measurement of DAC resolution, physical left/right routing or lossless playback.

See also: [Quiet PCM consumers](quiet-routing.md).

## Which width reaches the buffer?

- Setup stores callback pointer `0x0035f1c1` at `0x0c1a8920..0x0c1a8922`. Both buffer-size branches meet at `0x0c1a893c`, which selects 24. At `0x0c1a89c6..0x0c1a89d0` the local output descriptor gets two channels and this width. The call at `0x0c1a8a78` passes that descriptor to `a2dp_audio_init`.
- The common context starts at `0x201002d8`. Its bytes +4/+5 describe **output** channels and width. Its active codec record starts at +0x28; the byte at +0x2d describes the **stream** width. The call at `0x0c1029a8` goes through `0x0c1b5de0` to `0x0035eeb8`, reading device byte +0x49. The result is staged at stack +0x11. The SBC and AAC paths replace that byte with 16 from their own records at `0x0c1029da..0x0c1029dc`; the two LHDC paths do not apply that override before the common copy at `0x0c1029f2`.
- The upper-SRAM callback calls `0x0035f388` at `0x0035f22c`, reaching `0x0c102c20` (file `0x0eac20`). This precedes the call to `audio_process_run` at `0x0035f24e`. When the widths match, the call at `0x0c102ea6` passes the full byte count B to [operation 2](codec-operations.md), loaded at context +0x58.
- For **24-bit output and a 16-bit stream**, `0x0c103232..0x0c10323c` passes B >> 1 instead. For B divisible by four, the loop at `0x0c10326e..0x0c103286` expands B/4 signed halfwords into words **backwards**, in place. Each value becomes `sample × 256`: −32768 becomes −8388608 and 32767 becomes 8388352. The low eight bits are zero at this step. Other width mismatches reach the diagnostic at `0x0c1037c0`, not another converter in this branch.

## Pair selection remembers the previous mode

On the traced route, the test at `0x0c102f12` reads the selector from `0x20100270 + 0x40` for context state 2 and from context +0x18 otherwise. The channel-count test requires 2; its alternative references `a2dp_audio_channel_select`. For an input pair (A, B), the following operations apply within this selector only:

| Mode | Output pair | 16-bit loop | 24-bit word loop |
| --- | --- | --- | --- |
| 2 | (A, A) | `0x0c103372` | `0x0c103478` |
| 3 | (B, B) | `0x0c1033d6` | `0x0c103498` |
| 1, steady | (M, M), M = floor((A+B)/2) | `0x0c1033a8` | `0x0c103308` |
| 1 after 2 | Copy A over B before averaging | `0x0c10351a` | `0x0c1035a6` |
| 1 after 3 | Copy B over A before averaging | `0x0c1034f4` | `0x0c103580` |

The previous mode byte is `0x201002d5`, updated at `0x0c102f56`. On the transition into mode 1 from 2 or 3 the **current buffer** is first processed with the previous lane selection. This is not a replay of previous audio. For example, with (12, −15) on successive buffers, a 2 → 1 → 1 sequence gives duplicated 12, 12, then −2. The average uses an arithmetic right shift, not truncation toward zero. These selector numbers need not mean the same thing as [operation 13](codec-operations.md). Some routes bypass this processing.

## Two different tests for quiet PCM

1. **Before pair selection**, the call at `0x0c102f22` enters `0x0c078178`. It inspects **bytes**, not signed samples: the loop accepts only `((byte − 4) & 255) > 248`, i.e. 0–3 and 253–255. A different byte clears `0x200c81b7` and `0x200ce667`. With the first flag clear and a separate predicate true, the 15th qualifying buffer from zero sets that flag. This is not a simple amplitude threshold.
2. **After pair selection**, a separate path at `0x0c102f6e` calls `0x0c101a98`. It reads only the first lane per frame, using a signed halfword or a word arithmetically shifted right eight bits. For each 500 frames, a sum of absolute values **strictly below 10,000** increments a consecutive quiet-block count; otherwise the count resets. The mean absolute threshold is 20 in those units. At a block boundary after at least four times the rate in frames, the code compares this count against `floor(4 × rate / 500)` for the checked rates. At 44.1 kHz that is **352** quiet blocks at a first evaluation boundary of **353** blocks; at 48 kHz both numbers are **384**. The result byte is at `0x20100220 + 0x18 + device_index`. These counts assume uninterrupted processing from cleared state. They do not prove that the earbuds pause playback or change power mode.

## Reproduce

Run `python3 analysis/verify_codec_pcm.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_codec_pcm.py) verifies the digest, callback and conversion paths, copy and averaging instructions, and selected counter constants without executing the firmware.
