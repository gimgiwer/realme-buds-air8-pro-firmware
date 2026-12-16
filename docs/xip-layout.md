# Main XIP: audio rate and input gain tables

English | [Русский](xip-layout.ru.md) · [Byte evidence](byte-evidence.md) · [Audio gain](audio-gain.md)

This note classifies **509 bytes** in the unpacked **1.1.0.90** main XIP image. Capture and playback have separate rate lookup records, and two unrelated input-gain paths use much smaller signed tables. A stored rate does not prove that a wireless codec offers it or that a physical device uses it. No hardware was operated.

| Unpacked file span (end excluded) | Bytes | Read as |
| --- | ---: | --- |
| `0x1c1610..0x1c16d0` | 192 | Sixteen 12-byte capture-rate records. |
| `0x1c16d0..0x1c16e0` | 16 | Sixteen signed capture volume entries. |
| `0x1c16e0..0x1c1800` | 288 | Eighteen 16-byte playback-rate records. |
| `0x1c1b54..0x1c1b5c` | 8 | Eight signed analog input gain steps. |
| `0x1c1b5c..0x1c1b61` | 5 | Five nominal analog input gain defaults. |

See also: [Analog gain steps and digital compensation](xip-analog-input-gain-balance.md).

## Rate tables and their asymmetry

- **Capture:** `hal_codec_setup_stream` loads the capture table at `0x0c09e50c` and uses exact equality with the first word of each row. The step at `0x0c09e550` is 12 bytes and the limit at `0x0c09e55c` is 16. The hit path at `0x0c09e75e` reconstructs the row as `base + 12 × index`.
- **Playback:** The shared playback table is loaded at `0x0c09e252` for one path and `0x0c09ed54` for DAC2. The DAC2 loop advances by 16 bytes at `0x0c09ed6a` with limit 18 at `0x0c09ed64`. Both sides test that byte +8 is divisible by byte +9. The next two bytes are used in direction-specific decimation or interpolation and bypass branching, for example at `0x0c09e62e`, `0x0c09e6a8`, `0x0c09eea4` and `0x0c09eeca`. The DAC table has an additional trailing 32-bit value per row; the extent is verified but the trailing field is not named here.

The first word is the sample-rate key; the second is a clock value passed to the rate setup or used by the fractional-ratio path. Shared keys have the same first 12 bytes in both tables.

| Rate keys (Hz) | Stored clock (Hz) | In capture table? |
| --- | ---: | --- |
| 8,463 / 16,927 / 50,781 | 24,000,000 | All three |
| 7,350 / 14,700 / 22,050 / 44,100 / 88,200 / 176,400 / 352,800 | 22,579,200 | All except **22,050** |
| 8,000 / 16,000 / 24,000 / 32,000 / 48,000 / 96,000 / 192,000 / 384,000 | 24,576,000 | All except **24,000** |

The three 24 MHz keys take the “resample only” diagnostic when the inspected non-resampler branch is selected, at `0x0c09e5ee` → `0x0c09ec40` for capture and `0x0c09ee6a` → `0x0c09efbe` for DAC2. They are present but not universal direct-mode choices. On the inspected fractional path, the capture calculation at `0x0c09e920..0x0c09e930` divides a common clock query result **by** the row clock; DAC2 at `0x0c09edda..0x0c09edf2` divides the row clock **by** that query result. This establishes the code's opposite ratio directions, not an observed oscillator rate.

## Two different input gain mechanisms

- **Capture channel volume:** The getter at `0x0c097590` reads signed bytes `−99, 0, 2, …, 28`. It clamps unsigned indices above 15 to the last entry. `hal_codec_set_chan_vol` calls it at `0x0c09e17a` and passes the result to the capture gain routine at `0x0c09e1a8`. That routine has paths that combine the step with a per-channel offset and then use the dB conversion. A table value of −99 does not by itself prove unconditional muting in every context.
- **Analog input gain:** The selector at `0x0c0a3814` scans `−9, −6, −3, 0, 3, 6, 9, 12`. It picks the nearest bracket by comparing the sum of neighboring values with twice the request at `0x0c0a383c..0x0c0a3846`, using the lower endpoint only when the sum is strictly larger. The index, not the signed gain byte, enters a hardware gain field from `0x0c0a3886`. At setup `0x0c0a47fe..0x0c0a4812` copies five bytes, all 9, to `0x200d8e34`. This is a nominal initialization, not an identifying map of physical input pins or a measured gain.

Run `python3 -B analysis/verify_xip_layout.py unpacked.bin` with Capstone 5. The [read-only checker](../analysis/verify_xip_layout.py) verifies the image hash, byte ranges, both table strides and row counts, the gain bytes and selected consumers. It does not execute the firmware.
