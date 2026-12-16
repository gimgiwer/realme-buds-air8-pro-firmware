# Main XIP: local voice and recording diagnostics

English | [Русский](xip-media-worker-labels.ru.md) · [Byte evidence](byte-evidence.md) · [Voice audio](voice-audio.md) · [Voice timers](xip-label-middle.md)

This pass types **472 bytes and 16 strings** in the unpacked **1.1.0.90** image. Every string has a verified literal reader in a local audio routine. File ranges are half-open and include the final NUL and confirmed internal alignment. The text is diagnostic data, not a feature announcement or evidence of live recording.

| Unpacked file range | Bytes | Referenced data |
| --- | ---: | --- |
| `0x1a9c10..0x1a9c28` | 24 | One client-index format shared by the local MCPP audio open and close routines. |
| `0x1ab3b4..0x1ab459` | 165 | Five PCM request, ring-offset, getter and capture-cache labels/formats. |
| `0x1ab478..0x1ab491` | 25 | Local voice callback slot diagnostic. |
| `0x1ab494..0x1ab596` | 258 | Nine diagnostics for compressor initialization, configuration, cleanup, output length and recording setup. |

See also: [Local PCM ring reader](xip-local-pcm-worker.md).

## Three different PCM sizes and two return paths

- **Read request:** The setter checks the requested byte count against **1,920** at `0x0c137890` before storing it at `0x200cdaf8`. A separate ring-offset check uses **32,000** at `0x0c13792c`; that is the ring capacity used at initialization, not the permitted size of a single read.
- **Capture cache:** The stream setup compares its computed cache size against **4,096** at `0x0c138200`, before its stream-open call at `0x0c13821e`. The shipped 16 kHz, mono, s16 parameters compute **1,280** bytes. Neither number is the PCM ring capacity or a recorded callback duration.
- **Read status:** The getter at `0x0c137ae8` checks the destination pointer separately. When byte `0x200cdafc` is clear, `0x0c137b02` branches directly to unlock and return 1, bypassing the copy at `0x0c137b16`. With the gate set, the routine compares the available count with the requested byte count and returns 0 if insufficient. A return value of 1 alone does not establish that the call copied PCM.

## Local registration and compression

- **Two client tables:** The local MCPP `app_mcpp_open` and `app_mcpp_close` checks share the format at `0x1a9c10` via `0x0c110616` and `0x0c110712`. They compare the local index against 4. The voice callback installer at `0x0c1384c4` instead checks slots **1–9** and copies eight words into its own table. The `app_recording_connected` routine installs slot 7 at `0x0c139292` on its mode-2 branch; the diagnostic with that name is the separate null-pointer branch. The label is not an observation of a connection or a recording.
- **Compressor diagnostics:** Initialization and deinitialization use distinct function tags, and the configuration code has separate diagnostics for mismatched working settings and an unsupported processing length. On the checked codec-2 path, the comparison at `0x0c138e4a` checks each encoder return, as unsigned, against **1,024** before its accumulation at `0x0c138e5e`. It is not a check that the combined encoded chunk or FIFO holds at most 1,024 bytes. The local FIFO write at `0x0c138e6c` is after the loop. This does not show downstream framing, negotiated bit rate or what a phone received.

Run `python3 -B analysis/verify_xip_media_worker_labels.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_media_worker_labels.py) validates the digest, text boundaries, loads, local PCM and registration checks and the position of the encoder-return comparison. It does not execute the image, start recording, or inspect live data.
