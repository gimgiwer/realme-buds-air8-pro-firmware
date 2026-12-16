# Playback gain, PCM saturation and Elevoc dynamics

[Русский](audio-gain.ru.md) · [A2DP selection](cp-audio.md) · [EQ coefficients](eq-coefficients.md)

In **1.1.0.90**, three mechanisms must be kept separate. The playback path selects a signed volume curve. PCM code scales and saturates samples. A **different** path, the Elevoc ECNS plugin, has a concrete dynamic range control (DRC) preset. The DRC thresholds below are **not established playback limits**.

See also: [Call compressor gain and smoothing](xip-call-drc-gain.md).

See also: [DAC offset checks and playback gain](xip-playback-dc-compensation.md).

See also: [Decibels, linear gain and mute](xip-playback-db-linear-gain.md).

## Three 18-entry volume tables

The following are signed bytes in order, at **unpacked** file offsets. Values act as dB steps on the conversion path below. The list positions are internal indices, not phone volume percentages.

| Source | Offset | Values for indices 0 through 17 |
| --- | --- | --- |
| A2DP | `0x23dc90` | `-99 -52 -46 -41 -35 -30 -26 -23 -20 -17 -13 -10 -7 -5 -3 -1 0 0` |
| Alternate, selected on a slot 0 path | `0x23dca4` | `-52 -52 -41 -37 -33 -29 -25 -21 -18 -15 -12 -8 -6 -4 -2 0 0 0` |
| Initial / fallback | `0x23dcb8` | `-99 -54 -48 -42 -36 -32 -28 -24 -21 -18 -15 -12 -9 -6 -4 -2 0 0` |

- The initialized words at file `0x23ed24` give length 18 and pointer `0x2c255cb8`. The setter at `0x0c097530` restores this pair for a null table. After selecting SBC, AAC, LHDC or LHDC v5, calls at `0x0c1a88f6`, `0x0c1a8d98`, `0x0c1a8d28` and `0x0c1a8f86` install `0x2c255c90` instead. A separate path selects slot 0 at `0x0c1a9430` and installs `0x2c255ca4` at `0x0c1a9464`.
- `hal_codec_get_dac_volume` at `0x0c09755c` reads a signed byte and clamps out-of-range indices to the last entry. One stream setup path reads a byte at structure offset `+0x10`, shifts right once and looks up the result (`0x0c09e9a4..0x0c09e9ac`). Thus input bytes 16 and 17 both select index 8 here. For A2DP that gives −20 dB, about 0.1 in amplitude **before other factors**.
- At `0x0c09c728`, the unmuted conversion maps values below −98 to zero and 0 to unity. So −99 is a **mute sentinel** here. Other steps go through `0x0c0b3924`; its factors at `0x0c0b3a84` match −0.1, −0.5, −1, −3 and −9 dB. Two further factors are multiplied at `0x0c09c76a` and `0x0c09c770`. The table alone cannot predict acoustic output.

## What happens to PCM

The upper-SRAM call at `0x0035f24e` enters `audio_process_run` at `0x002c438c`. Both 24-bit samples in 32-bit words and signed 16-bit samples are arithmetically shifted right by two (`0x002c43b2`, `0x002c4506`). That stage alone is approximately **−12.04 dB** for large signals. It is not a measurement of total gain.

The next call at `0x002c43ca` reaches the software gain path via `0x002c4600` → `0x0c1a4110` → `0x0c1a407c`. The code checks an enable byte at context `+0x18`. Its packed-buffer branch calls `0x0c0e0d38`, where samples are converted to float, multiplied and converted back. A separate fade setup routine, `audio_process_vol_start_impl` at `0x0c1a3710`, checks a target in [0,1] and a nonzero duration in ms. It computes a step magnitude of `1 / (ms × floor(rate / 1000))`. The initialized rate is 44,100; this formula uses 44, not 44.1. This does not establish that the fade runs on every buffer.

Two later calls at `0x002c43fc` and `0x002c4454` reach `0x0c0df690` and `0x0c0de814`. There are explicit signed clamps (`SSAT`) to 24 bits at `0x0c0df730`, `0x0c0df74c` and `0x0c0dea74`, and to 16 bits at `0x0c0dedae`. In the latter processing routine, one branch blends processed and original samples before rounding and saturation. A clamp on individual samples is not evidence of an always-on dynamics limiter.

## The DRC preset belongs to an Elevoc configuration

The link is structural, not just a pair of diagnostic strings:

1. At `0x002b2e68`, code references `eve_plugin_xtm_ecns_dc`. On successful initialization the loop at `0x002b2eb4..0x002b2ef6` passes module ID, parameter pointer and size through an indirect call. The header at file `0x00a4dc` specifies **six 12-byte entries** starting at RAM `0x200b84c0` (file `0x00a370`).
2. The last entry at `0x00a3ac` is `(0x200b8240, 0x30, 0x10800)`. The same ID follows pointer `0x2c21eb40` at file `0x206ef0`. That pointer leads to the Thumb table for create/process/configure at `0x0c10524c`, `0x0c105310` and `0x0c105108`. Creation references the name `drc` and stores this table. The setter checks the size against 48 before calling `0x0c10544c`.
3. RAM `0x200b8240` corresponds to file `0x00a0f0`. Its 48 bytes decode as follows. Ratios and time units are inferred from the arithmetic; the two threshold names and units also appear in a diagnostic.

| Offset | Value | Evidence |
| --- | --- | --- |
| `+0x00` | 1 | Processing enabled in the preset. The zero path bypasses dynamics, with format conversion if needed. |
| `+0x04 / +0x08` | −13 dB / 12 | Compression threshold and ratio. Above the knee, the gain correction uses `(threshold − level) × (1 − 1/ratio)`. |
| `+0x0c / +0x10` | 2 / 100 | First smoothing pair, consistent with milliseconds. |
| `+0x14 / +0x18` | −120 dB / 0.25 | Expansion threshold and second ratio parameter. |
| `+0x1c / +0x20` | 10 / 100 | Second smoothing pair. |
| `+0x24` | +10 dB | Post-gain, approximately 3.162 × amplitude, stored at state `+0x6c`. |
| `+0x28 / +0x2c` | 0.0 / 0 | The first contributes a lower bound in the low-level branch; the second is logged. No further names assigned. |

The processor supports type `0x0200` (signed 16-bit conversion) and `0x0403` (float path). Its core at `0x0c105698` takes the **maximum absolute sample** in a block, not RMS. Constants and calls at `0x0c1056ee..0x0c105706` correspond to `20 × log10(peak + 1e-8)`. The four smoothing coefficients follow the form `exp(−ln(9)/(rate × time × 0.001))`. The loop at `0x0c105796..0x0c1057ba` updates gain sample by sample, multiplies by post-gain and carries the final gain into the next block. This demonstrates an ECNS configuration and processing code, not that any particular call used those settings or that the music path used this module.

## Reproduce

Run `python3 analysis/verify_audio_gain.py /path/to/unpacked.bin` with Capstone 5. The [checker](../analysis/verify_audio_gain.py) verifies the image digest, table selection, conversion constants, PCM branches, module registration and preset fields without executing firmware.
