# Voice recording: from microphone PCM to Opus (1.1.0.90)

English | [Русский](voice-audio.ru.md) · [Call audio](call-audio.md) · [Key dispatch](key-dispatch.md)

The MCU has a real **16 kHz mono PCM → Opus** path in its `ai_voice` and recording code. It is separate from the HFP mSBC/CVSD path. A named recording callback requests **640 PCM bytes** at a time; the generic implementation also has a 1,920-byte default. On the codec-2 branch these are one or three **20 ms** encoder calls, not distinct durations per Opus call. This is static firmware evidence, not proof that each assistant uses Opus, that a service is currently available, or that a phone received any audio.

See also: [Opus tables after the sensor image](xip-post-sensor.md).

## Capture and the PCM ring

All addresses are virtual except explicit unpacked file offsets. Thumb pointers include bit 0.

- Configuration at `0x200cdccc` (file `0x243c50`) contains rate 16,000 at `+4`, channel count 1 at `+0x0c`, width 16 at `+0x0d` and Thumb callback `0x0c137975` at `+0x18`. Stream setup at `0x0c13821e` calls `af_stream_open` at `0x0c1a4dc4` with arguments (0, 1, config). Setup computes the buffer size at `0x0c1381d4..0x0c138204` as `40 × floor(rate / 1000) × channels × bytes_per_sample`, using the lookup at `0x2c220c9c`. The initialized format gives **1,280 bytes**. This buffer capacity is not the length of every callback or a measured time.
- The capture callback at `0x0c137974` can skip early buffers or call an optional preprocessor. Its normal sample loop at `0x0c1379c0` reads signed halfwords, computes **×12**, saturates to signed 16 bits and writes back. At `0x0c1379e8` it appends the resulting buffer to the ring at `0x2010f170`. Setup initializes that ring with capacity `0x7d00` (32,000 bytes) at `0x0c1381b6..0x0c1381bc`. This gain applies to the traced capture branch, not playback or HFP universally.
- A separate 25-block, 12-byte mailbox (descriptor file `0x208ce8`) wakes the thread named `ai_voice`, whose entry is `0x0c1382e8`. The capture callback publishes a three-word event with tag 4 at `0x0c137a58..0x0c137a6a` via `0x0c137694`. The thread’s byte table at `0x0c138338` dispatches tag 4 to `0x0c138342` and, for the selected ready client, calls its process pointer at `0x0c138360`. The mailbox transports the event, not the PCM samples. Its other client branches are not assumed to be Opus.

## Recording client and frame sizing

The `app_recording_connected` routine at `0x0c13923c` installs client slot 7 through `0x0c139292` → `0x0c1384c4` on its mode-2 branch. The first and third non-null actions in that installed set are the start callback `0x0c139375` and process callback `0x0c137c39`. The installer copies eight words to the client record, placing the process pointer at `+0x30` from the record base.

- The start callback requests `0x280` (640) bytes at `0x0c139390` via `0x0c137890`. The read count is stored at `0x200cdaf8` and initialized to `0x780` (1,920) bytes at file `0x243a7c`. The latter is also the ceiling accepted by that setter, and its restore value at `0x0c138018..0x0c13801e`. Do not equate the read counts with the capture buffer size.
- Process callback `0x0c137c38` calls `0x0c137b4c` at `0x0c137c4a`. After verifying sufficient PCM, it calls `app_ai_voice_get_pcm_data` (`0x0c137ae8`) to copy from the ring by offset. At `0x0c137be8` it calls the compressor `0x0c138df4` with half the byte count as its sample-count argument. Its format selector comes from live per-client state, not the name of the recording action.
- Compression initialization at `0x0c138cf0` validates the length and uses `0xcccccccd` with a high-word shift of 9 to derive the count of **640-byte** chunks (stores count at `0x200cdd10+0x1d`, `0x0c138d0c..0x0c138d16`). The loop at `0x0c138e34..0x0c138e62` runs only on codec selector 2 after initialization, steps the PCM pointer by input bytes divided by chunk count, and advances the output pointer by bytes actually produced. For 640 B the count is 1, for 1,920 B it is 3. The duration follows from `640 / (2 × 16000) = 0.020 s` per chunk of s16 mono.

## Encoder initialization, selection and output

The codec-2 init branch calls `0x0c138c4c` → `0x0c1b5fc0` → `0x0035ecec` to copy 32 bytes from the preset at `0x200cdcf0` (file `0x243c74`) into working config `0x200cdd34`. The preset supplies one channel, 16,000 Hz, a 64,000 value sent to bitrate control, and frame scalar 200. This last number is an internal setting: the setter maps it to enum 5004 at `0x0c0b480a..0x0c0b481a`.

1. The inner call at `0x0c138e46` reaches `0x0035ec0c` through `0x0c1b5930`. Its reinitialization branch creates the actual Opus context at `0x0035ec5e` → `0x0035f498` → `0x0c0b4510`. The internal encoder diagnostic loads version literal **`1.0.0.6`** from `0x2c216208` at `0x0c0b453e`. Previously cited `0x2c2161b0` is zero padding before the tables, not that string.
2. The SRAM caller passes zero for the wrapper's header selector. At `0x0c0b4602..0x0c0b460e`, zero installs `0x0c0b3fb5`, the no-header handler, rather than `0x0c0b4015`. The linked call at `0x0035ecb4` → `0x0035f4a8` → `0x0c0b48fc` loads the installed pointer and branches through it at `0x0c0b4928`. The no-header handler calls the encoder core `0x0c0b8f30` at `0x0c0b3fce` and writes the actual produced length at `0x0c0b3fd8`. The presence of a second wrapper elsewhere does not mean this branch adds that wrapper's header.
3. The compressor appends the resulting bytes to its **internal FIFO** at `0x200cdd18` via `0x0c138e6c`. This trace stops there. The 64,000-bit/s encoder request and the chunk duration do not determine exact encoded lengths, measured bit rate or user-visible latency.

## Reproduce

Run `python3 analysis/verify_voice_audio.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_voice_audio.py) verifies the hash, capture and recording registrations, ring size, chunk arithmetic, both veneer chains, no-header selection and version literal. No target execution is involved.
