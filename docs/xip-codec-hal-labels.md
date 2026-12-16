# Main XIP: codec HAL volume, stream and clock labels

English | [Русский](xip-codec-hal-labels.ru.md) · [Byte evidence](byte-evidence.md) · [Other audio labels](xip-label-earlier.md)

The **1.1.0.90** unpacked image contains 16 independently referenced diagnostic names in these 12 half-open spans, totaling **364 bytes**. Each span includes the NUL terminator of every listed name and no alignment bytes. Code addresses below are Thumb execution addresses; table ranges are unpacked file offsets. The traced branches identify routine responsibilities, not live routing, clock rates, or enabled features.

| File span | Bytes | Referenced labels |
| --- | ---: | --- |
| `0x19e76c..0x19e785` | 25 | `hal_codec_get_dac_volume` |
| `0x19e788..0x19e7a5` | 29 | `hal_codec_get_input_path_cfg` |
| `0x19e7f0..0x19e807` | 23 | `hal_codec_setup_stream` |
| `0x19e808..0x19e81f` | 23 | `hal_codec_set_chan_vol` |
| `0x19e868..0x19e8a9` | 65 | `hal_codec_rs_adc_enable`, `hal_codec_rs_enable`, `hal_codec_fir_enable` |
| `0x19e8ac..0x19e8d9` | 45 | `hal_codec_iir_eq_enable`, `hal_codec_iir_enable` |
| `0x19e8dc..0x19e8f8` | 28 | `hal_codec_dac2_setup_stream` |
| `0x19e954..0x19e963` | 15 | `codec_anc_open` |
| `0x19e964..0x19e972` | 14 | `codec_hw_open` |
| `0x19e974..0x19e991` | 29 | `codec_int_stream_reset_state` |
| `0x19e994..0x19e9c3` | 47 | `codec2_int_stream_close`, `codec2_int_stream_open` |
| `0x19ea14..0x19ea29` | 21 | `hw_codec_iir_get_cfg` |

See also: [DAC routing and playback rate keys](xip-playback-dac-rate-paths.md).

See also: [Capture path masks and channel order](xip-input-path-config.md).

## Input path and channel volume

**One input-path name, two different return values.** The routines at `0x0c09749c` and `0x0c0974e8` both scan seven 8-byte rows at `0x200ce334`, matching the first byte exactly. On a hit, the first returns the full word at row offset +4. The second isolates the low 20 bits and counts the set bits at `0x0c09750e..0x0c09751c`. Both failure branches load the same `hal_codec_get_input_path_cfg` string at `0x0c0974b6` and `0x0c097502`. The ANC-assist caller passes selector 8 to both at `0x0c0f6868` and `0x0c0f687e`, and masks the first result down to 20 bits itself. A count of configured positions is not a physical microphone count.

**Playback DAC volume and capture-channel volume are not interchangeable.** The DAC getter at `0x0c09755c` loads a table pointer and a separate length; it returns a signed byte by index or the last byte when the unsigned index is out of range. Its diagnostic name is loaded at `0x0c097576` only on the null-table branch. The separate capture-channel routine at `0x0c09e170` rejects the playback selector 0 using the diagnostic about `AUDIO_OUTPUT_SW_GAIN`. The normal capture branch reads its own signed table via `0x0c097590`, masks input bits 18 and 19 out with `0xc0000`, then clears one remaining least-significant set bit per iteration. It maps the selected bit through `0x0c09c2e8`; a mapped index from 0 to 4 reaches `0x0c09c514` at callsite `0x0c09e1a8` as a one-bit mask plus the gain step. The input positions 18 and 19 are not ignored everywhere: the capture setup code at `0x0c09e37a..0x0c09e39e` treats them separately, translating them to bookkeeping flags `0x20` and `0x40`. See [the volume tables](audio-gain.md) and [the capture table](xip-layout.md).

## Main codec and second DAC setup

The main setup is at `0x0c09e208` (its second argument separates the playback and capture branches); second-DAC setup is at `0x0c09ecd8`. Both playback setup paths read a change mask from config +`0x14`. This mask is separate from the channel-position mask at config +`0x0c`.

| Bits in config +`0x14` | Observed setup work |
| --- | --- |
| 0 | Check the sample-width byte, with branches for 16, 24 and 32. The main and second-DAC width tests start at `0x0c09e228` and `0x0c09ed2a`. |
| 1 | Look up the requested rate. The second DAC checks up to 18 entries at stride 16 via `0x0c09ed54..0x0c09ed70`; the main capture path separately looks at up to 16 entries at stride 12 via `0x0c09e50c..0x0c09e55e`. |
| 2 or 3 | Enter the playback channel-setup block. Both starting checks use mask `0xc`; they do not prove separate UI options for the two bits. |
| 4 | Run the applicable volume branch. Main capture can call the per-channel setter at `0x0c09e74a`; the playback destinations differ as below. |

On the checked volume branches, **both** playback routines shift the config byte at +`0x10` right by one before calling the same DAC getter. Main playback calls `0x0c09c728` from `0x0c09e9ac`, reaching a path that caches the gain step and can tail-call a software gain callback. Second-DAC setup instead calls `0x0c09c654` from `0x0c09ef16` with mask 3, selecting both digital gain fields of that setter. Sharing an index and table therefore does not imply sharing a gain sink. The two playback paths also share format strings for unsupported sample rate and invalid sample width; the routine names distinguish the routes. See [stream lifecycle](stream-lifecycle.md).

## Clock diagnostics and stream state

- **Five clock routines, one diagnostic format.** The ADC resampler, other resampler, FIR, IIR EQ and IIR bodies load their own names at `0x0c09ccdc`, `0x0c09c4e4`, `0x0c09cb3a`, `0x0c09ca0a` and `0x0c09c8e0`. Each reaches the same “requested speed should be no greater than configured speed” diagnostic only when the selected speed falls below the requested one in that comparison. These names and branches do not show ANC/EQ/resampling were enabled together, or at which speed a particular stream ran.
- **Open checks are not a list of supported modes.** `codec_anc_open` calls the same rate-family helper `0x0c09f2a8` for two inputs at `0x0c0a553c` and `0x0c0a5544`; the first mismatch branch compares the helper results, not raw rates. `codec_hw_open` at `0x0c0a509c` merges a new user mask with existing bits, and the already-open branch checks its saved resampling state before the name load at `0x0c0a50e8`.
- **Reset and second-stream state differ.** `codec_int_stream_reset_state` at `0x0c0a5470` indexes 28-byte state records; the checked branch clears the word at +`0x10` only when the byte at +9 is zero, otherwise reaching the “reset after started” diagnostic. The second-stream open and close paths at `0x0c0a59ac` and `0x0c0a59e4` instead set and clear a shared state byte at +`0x40`. The close path can invoke second-DAC setup at `0x0c0a5a28` with only the volume-work bit set first.
- **A compiler name, not a feature count.** The name `hw_codec_iir_get_cfg` loads at `0x0c0adc36` when the signed parameter count at input +8 exceeds 40 (`0x0c0ad956..0x0c0ad95a`). This confirms the diagnostic name of the [EQ coefficient preparation routine](eq-coefficients.md), not 40 user-selectable filters.

Reproduce with `python3 -B analysis/verify_xip_codec_hal_labels.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_codec_hal_labels.py) validates the unpacked image digest, all name extents, their literal loads, and the cited static controls without executing the firmware.
