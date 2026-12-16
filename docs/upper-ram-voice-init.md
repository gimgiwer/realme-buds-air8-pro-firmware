# Main upper RAM: mSBC sizing and Opus initialization

English | [Русский](upper-ram-voice-init.ru.md) · [Call audio](call-audio.md) · [Voice capture and encoding](voice-audio.md) · [Firmware map](firmware-map.md)

Static evidence for stock firmware **1.1.0.90**. This report covers ordinary codec setup and PCM bookkeeping in Main upper RAM. File offsets are half-open in the unpacked image. File `0x019b88` maps to the instruction view at `0x0035c000` and the load view at `0x2015c000`. No firmware or device was run.

## mSBC counts 120 samples inside its own wrapper

The call codec record at file `0x2060b0` selects mSBC initialization. The ordinary setup call at `0x0c1008cc` passes through veneer `0x0c1b58a0` to upper-RAM initialization `0x0035eb04`. It assembles setup words `0x0000001a` and `0x0101080f`. The latter contains bytes **15, 8, 1, 1** in little-endian order. The wrapper copies three words from its arguments to state `+0x838`; the caller does not establish a value for the third word on this path.

The wrapper multiplies bytes at **+0x83c, +0x83d and +0x83e** to get **15 × 8 × 1 = 120**, then stores that number at `+0x840` (write at `0x0035eb5c`). The encoder wrapper, reached from `0x0c100a08` through `0x0c1b5f00`, reads the count at `0x0035eb98` and decreases the input PCM byte count by twice that value at `0x0035eb9e`: **240 bytes**, or **7.5 ms** of 16 kHz mono s16 PCM. This is independent evidence for the unit already recovered from the caller's frame arithmetic. It describes input PCM, not a radio packet length.

In the same setup, the call at `0x0c1008d2` resets a separate **0x1500-byte** decode working area. The following call at `0x0c1008de` reaches the small settings helper `0x0035e7e4` with selector 1 and stores the value 1 at working offset `+0x14f5`. No purpose is assigned to that byte. The encoder's setup and encode calls use the two upper-RAM veneers at `0x0035c010` and `0x0035c018`; their targets are outside the unpacked image's mapped code. This report does not reconstruct the external backend.

## Opus local arena and configuration lifetime

The recording path calls upper-RAM setup at `0x0035ecec` from `0x0c138c4c`. If the ready byte at `0x20110970` is clear, the routine copies **32 bytes** from the supplied format preset to `0x200cdd34`, initializes a heap at `0x0035ed12` over the supplied **0x14000-byte (80 KiB)** area, stores the arena handle at `0x2011096c` and sets the ready byte. A repeat setup while that byte is set returns without copying the preset again. The area size is a local workspace input, not a measured live allocation or frame size.

The create/reinitialize branch at `0x0035ec0c` clears an existing encoder handle at `0x20110978` after releasing it, then assembles four ordinary callbacks on its stack. This table supplies local allocate, resize and release wrappers using the arena handle, plus a diagnostic callback. The configure branch loads the stored PCM sample rate **16,000 Hz** and channel count **1**, then creates the encoder at `0x0035ec5e`. On the successful wrapper path it stores the new handle at `0x0035eca2`. The close call at `0x0c138db8` reaches `0x0035ed30`; when ready, it releases and clears the encoder handle and any nonnull secondary handle, then clears the ready byte. This close routine does not clear the arena-handle slot itself.

## Exact Opus control requests

Five calls to the wrapper at `0x0035f368` lead to the checked Opus control dispatcher in XIP. The table matches the emitted numbers to names and values in the [public Opus header](https://opus-codec.org/docs/opus_api-1.3.1/opus__defines_8h_source.html). The header confirms the constants, not the version embedded in this firmware.

| Upper-RAM call | Local selector | API request | Value supplied |
|---|---:|---|---|
| `0x0035ec6a` | 0 | 4002, bitrate | 64,000 bit/s |
| `0x0035ec76` | 1 | 4040, expert frame duration | Encoded as 5004 for 20 ms from internal scalar 200 |
| `0x0035ec82` | 2 | 4006, VBR | 0 (off) |
| `0x0035ec8e` | 3 | 4010, complexity | 0 |
| `0x0035ec9a` | 6 | 4000, application | 2049 (audio) |

The wrapper checks state and validates certain input choices, but on these five dispatch paths it returns zero after the core control call instead of returning the core's status. The requests therefore establish what the firmware asks for, not that every setting was accepted, an exact encoded length, or a measured bit rate.

## Reproduce

The checker verifies **11 upper-RAM entry witnesses and 14 disjoint literal spans (92 bytes)**. The local pools are exact, and the optional candidate walker adds no speculative roots in adjacent code. The verifier does not handle any encoded payload.

```sh
python3 analysis/verify_upper_ram_voice_init.py unpacked.bin
```
