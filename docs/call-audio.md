# Call audio: CVSD, mSBC and the PCM path

[Русский](call-audio.ru.md) · [Gain and Elevoc DRC](audio-gain.md) · [Image map](firmware-map.md)

The call path in **1.1.0.90** has two codec records: CVSD at 8 kHz and mSBC at 16 kHz. Both process **15 ms of mono PCM per nominal block**. The local capture stream runs at 32 kHz, and the local playback stream can also run at 32 kHz. Neither setting demonstrates a third Bluetooth codec. This is a static trace, not a recording or a latency measurement.

See also: [Voice capture and encoding](voice-audio.md).

See also: [Voice module lists and preset order](voice-module-registry.md).

See also: [Call PCM channel order at the RAM1 handoff](ram1-voice-pcm-handoff.md).

See also: [mSBC and CVSD workspaces: setup and cleanup](xip-call-codec-workspaces.md).

See also: [Local ring-tone timers and cancellation](xip-local-ringtone-timers.md).

## Which routines actually encode and decode?

At `0x0c1a93e2` the caller obtains the selector, stores it at `0x2013bef8` and substitutes 1 for zero (`0x0c1a9798`). In `voicebtpcm_pcm_audio_init` (`0x0c0ffe88`), the call at `0x0c0fffc2` reads it back via `0x0c1a9ac8`. The comparisons choose the following records. File offsets refer to the **unpacked** image. Function addresses are execution aliases with the Thumb bit cleared.

| ID | Codec | Record in file | Init (+0) | Close (+4) | Encode (+8) | Decode (+12) |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | CVSD | `0x2060c4` | `0x0c100e00` | `0x0c100e34` | `0x0c100e54` | `0x0c100e90` |
| 2 | mSBC | `0x2060b0` | `0x0c100870` | `0x0c100950` | `0x0c1009a8` | `0x0c100a50` |

The records contain four pointers each, with four other bytes between them. The firmware names all four codec operations in diagnostics: `bt_sco_codec_cvsd_encoder`, `bt_sco_codec_cvsd_decoder` and their `msbc` counterparts. The data alias `0x2c1009e0` falls *inside* the mSBC encoder; `0x2c1a7ec4` is a literal pointing to `adjust_btpcm_msbc_tx` at `0x2c1c5328`, not an entry point.

- The active pointer is at `0x200fe300`. The init call is at `0x0c0fffda`; the close call at `0x0c100128` precedes clearing the pointer. The ready byte is at `0x200fe2f0`.
- Capture calls `process_uplink_bt_voice_frames` (`0x0c0ffc5c`) at `0x0c1a7b58` or `0x0c1a7d28`. The encoder call at `0x0c0ffdbe` uses offset +8.
- Playback calls `process_downlink_bt_voice_frames` (`0x0c0ffb68`) at `0x0c1a7f9a`. The decoder call at `0x0c0ffb9a` uses offset +12.
- There is a selector-3 rate branch (`0x0c1a95c8` → `0x0c1a97fc`, 32000). But the codec dispatch above routes values other than 1 and 2 to the invalid-type diagnostic at `0x0c1000b2`. This branch is **not** evidence that LC3-SWB works.

## One block, two PCM units

The initializer stores the codec rate `R` at `0x200fe2f4` and `15 × trunc(R / 1000)` at `0x200fe2fc`. For the two positive rates, `SMULL` with `0x10624dd3` followed by a high-word shift of 6 yields 8 or 16. The reverse subtraction at `0x0c0ffeda` multiplies by 15. Both directions double sample counts to byte lengths before dispatch.

| Codec | R | Samples per 15 ms | PCM bytes | PCM per unit |
| --- | ---: | ---: | ---: | ---: |
| CVSD | 8000 | 120 | 240 | 60 samples / 120 bytes |
| mSBC | 16000 | 240 | 480 | 120 samples / 240 bytes |

All four routines multiply the PCM length by `0x88888889` using `UMULL` and shift the high word right by 6 (CVSD) or 7 (mSBC). This divides the length by 120 or 240 respectively. The mSBC encoder advances by 240 PCM bytes at `0x0c100a1a`; the CVSD decoder advances by 120 at `0x0c100f1c`. Each unit represents **7.5 ms** of PCM. These are not radio packet lengths.

## Local streams and rate conversion

`af_stream_open` (`0x0c1a4dc4`) receives stream 0 twice. The capture call at `0x0c1a94cc` installs `0x0c1a7948` with 32 kHz, 16 bits and a buffer of `1920 × C` bytes. `C` comes from a channel-count getter, not a fixed microphone count. Playback at `0x0c1a954a` installs `0x0c1a7ed8` with one channel, 24 bits in 32-bit storage. A word at `0x2013bf78` selects the playback configuration and the arguments passed to voice initialization:

| Word | Call site | First six arguments | Playback buffer |
| --- | --- | --- | --- |
| Zero | `0x0c1a97e4` | `(R, 16000, R, 32000, R, 4)` | 960 bytes for CVSD, 1920 for mSBC |
| Nonzero | `0x0c1a95f0` | `(R, 16000, 16000, 32000, 32000, 4)` | 3840 bytes |

The full buffers correspond to 30 ms at the local rates. The second and third arguments are intermediate capture/playback rates; the fourth and fifth are the local stream rates. Conditional calls to `0x0c1b58d0` appear on capture at `0x0c0ffca0` and `0x0c0ffd94`, on playback at `0x0c0ffbc0` and `0x0c0ffc02`. The code adjusts counts by rate ratios. **Rate conversion and frame resizing are separate.**

At `0x0c0fff6a`, the initializer calls `0x0c1002b8` with three duration arguments all set to 15. The equalities at `0x0c10031c` and `0x0c1003e2` lead to `0x0c100418`, clearing both resize flags (`0x200ff318`, `0x200ff310`). With these values the wrappers use the direct processors, not the slot-0 `frame_resize_process_capture` / `frame_resize_process_playback` routines (`0x00209838` / `0x002098f0`).

## Which samples reach Elevoc?

1. After optional rate conversion, `0x0c0ffcb6` checks for a multiple of four samples. The loop at `0x0c0ffcd0..0x0c0ffcf6` reads signed 16-bit groups `[A,B,C,D]`, compacts `[A,B,C]` in place and writes D separately via `0x200fe6fc`. The input advances 8 bytes and the compacted output 6.
2. On the processing branch, `0x0c1004e4` calls `0x0c1001a0`. This divides the compacted count by three. It also reads one halfword every four bytes from `0x200d12d0`. The pointer list at file `0x2060a0` orders the inputs as A (`0x200fe904`), B (`0x200fe704`), C (`0x200fef04`) and that extra sequence (`0x200ff104`). D (`0x200fed04`) is passed separately. The [local PCM adapter](main-voice-pcm-adapter.md) traces the added sequence to the high halfword of the second input word at the 16 kHz capture callback `0x0c07f204`. This still does not identify a physical microphone or reference source.
3. Initialization at `0x0c1003ac` reaches `0x002b2e60`, which references `eve_plugin_xtm_ecns_dc`. The call at `0x0c100246` reaches `0x002b2f70` via a veneer. It takes the core at `0x20101754 + 12` and calls vtable offset +8. The log arguments at `0x002b2d4a` and `0x002b2d66` identify +8 as Elevoc Vocplus `process`, not `co_process` (+12).
4. The processed route passes `0x200feb04` to the copy-like helper at `0x0c100250`; an alternative at `0x0c10026c` uses C alone. Both return one sample per group. The trace establishes a path into the plugin, not which presets ran during any particular call.

Playback uses `0x0c0e109c` to expand signed 16-bit samples into words by shifting left eight bits. The direct path through `0x0c100510` → `0x0c0e1cf4` includes a float-processing branch that rounds and saturates to signed 24 bits (`SSAT` at `0x0c0e1d74`). This explains the local 24-bit format without implying 24-bit information in the decoded speech.

**Check:** `python3 analysis/verify_call_audio.py unpacked.bin` (Capstone 5). It checks the image digest, records, instruction operands, literal references and frame arithmetic without running firmware.
