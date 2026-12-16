# Main XIP: call state readers and playback equalizer

English | [Русский](xip-audio-state-islands.ru.md) · [Call audio](call-audio.md) · [Voice DSP presets](ram1-voice-dsp.md) · [Firmware map](firmware-map.md)

Static evidence for stock firmware **1.1.0.90**. Unpacked file offsets use half-open intervals. Main XIP instructions map from file by adding `0x0c018000`; flash-data pointers use `0x2c018000`. No firmware or device was run.

See also: [Local XIP audio arithmetic](xip-local-audio-math.md).

## Uplink state reads in the scoped gap

The original search interval was `0x0cf334..0x0d2ba4`. Two read-only helpers at the end of the gap have direct ordinary callers in `process_uplink_bt_voice_frames`. Each is a six-byte Thumb stub: load a pointer, read an unsigned byte and return. Its alignment halfword is not part of the function.

| Read-only helper | RAM byte | Literal in file | Ordinary caller |
|---|---|---|---|
| `0x0c0eab8c` | `0x200ca7a9` | `0x0d2b94..0x0d2b98` | `0x0c0ffd08` |
| `0x0c0eab98` | `0x200ca7a8` | `0x0d2ba0..0x0d2ba4` | `0x0c0ffdf8` |

Both bytes are initialized to **0xff** at file `0x24072c..0x24072e`. When both reads return that value, the checked branch calls the standard voice-processing wrapper at `0x0c0ffe06` and continues at `0x0c0ffd52`, skipping the extra lane-selection pass. This is a static path for the initialized pair, not a capture of live state or an identification of physical microphones. No other bytes in the original gap were assigned a meaning by this pass.

## Adjacent ordinary playback EQ

This is **call playback PCM**, not the call-uplink Elevoc preset or the A2DP hardware EQ. Setup copies a 1,020-byte configuration into working memory using the flash pointer loaded at `0x0c100314`. It selects the EQ header at copy offset **+0x210** if the **intermediate playback** rate is 8,000 Hz; the other branch uses **+0x24**, used with 16,000 Hz in the nominal setups. The calls at `0x0c1003a2` and `0x0c1003f8` lead through the constructor to `0x0c0e1a20` and store the EQ instance at `0x200ff30c`.

| Intermediate playback | Preset start | Stored bypass word | Overall input gain | Section slots |
|---|---|---:|---:|---:|
| 16 kHz, nominal non-8-kHz branch | `0x2060f8` | 0 | −21 dB | 9 |
| 8 kHz | `0x2062e4` | 0 | −13 dB | 5 |

The 12-byte header is **(bypass word, gain binary32, count)**. For the stored types in these presets, each 24-byte slot has a low-byte type at +0, frequency in Hz at +4, gain in dB at +8, and Q at +12. The last two binary32 words in each active slot are zero in these presets and are not read for the stored types (2, 3 and 8). The separate type-1 branch reads these offsets as the supplied b1 and b2 fields. See [the copied template layout](xip-call-playback-eq-template.md) for these words and the inactive slots. The type word has three zero upper bytes. The table at `0x0c0e13e4` is bounded by the type-minus-two check: it has nine 16-bit destinations. Selectors 2 and 3 build low-pass and high-pass forms, respectively, and 8 builds the peaking form. Gain values stored on low-pass or high-pass rows are not used in those filter formulas.

| Nominal rate | Stored sections, in order (type, Hz, dB, Q) |
|---|---|
| 16 kHz | (3,250,0,0.7), (8,200,+1,0.8), (8,850,0,0.9), (8,1500,+5.2,0.5), (8,3000,+11,0.8), (8,350,−3.5,0.8), (8,4500,+3,0.7), (8,7000,+5,1.2), (8,5700,+3.5,1.5) |
| 8 kHz | (3,400,−5,0.7), (8,400,−7,0.9), (**2,6500,+5,0.7**), (8,3000,+6,1.5), (8,2200,+6,1.5) |

### The 6.5 kHz entry in the 8 kHz preset

The third slot stores **6,500 Hz**, above the **4,000 Hz** Nyquist frequency of that configuration. At `0x0c0e1b7e..0x0c0e1b96` the initializer compares **2 × stored frequency** with the configured rate. When it is greater than or equal to the rate, the branch at `0x0c0e1b12` forwards **type 0** to the coefficient builder, not the original low-pass type. The default at `0x0c0e1a10` writes five **1.0** coefficients, and storage negates the two feedback terms. The section slot remains; in kernel order the coefficients are **[1, 1, 1, −1, −1]**. Their modeled numerator and denominator cancel, yielding an ideal unity transfer for this section. This is neither a 6.5 kHz low-pass at an 8 kHz sample rate nor a frequency clamped to 4 kHz. No bit-exact identity or measured acoustic response is claimed.

The normal downlink worker calls the PCM expander at `0x0c0ffbde` and the playback wrapper at `0x0c0ffbe6`. The no-resize branch calls `0x0c0e1cf4` at `0x0c100522`. It first checks frame length. With the bypass word zero it converts signed words to float, applies the preset scalar (the gain divided by 20 enters a base-10 exponent approximation), and calls the float biquad through `0x0c0e1d9a` → `0x0035d460`. It rounds samples to nearest with midpoint ties away from zero at `0x0c0e1d68` and saturates to signed 24 bits at `0x0c0e1d74`. These are local digital operations, not a claim about the radio format, total gain, or observed output.

## Reproduce

The checker lists **27 disjoint spans / 308 bytes** and verifies four entry witnesses. Only 8 of the data bytes are inside the original search interval; the rest are associated audio instructions' literal pools, the initialized state pair, the bounded EQ dispatch table and the consumed parts of the two EQ presets. The wider command and transport range is excluded.

```sh
python3 analysis/verify_xip_audio_state_islands.py unpacked.bin
```
