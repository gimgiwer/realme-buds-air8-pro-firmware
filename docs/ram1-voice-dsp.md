# Main RAM1: call PCM setup and voice DSP presets

English | [Русский](ram1-voice-dsp.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence index](byte-evidence.md)

Static evidence for stock firmware **1.1.0.90**. File spans are half-open offsets in the unpacked image. Main RAM1 file offset `0x0020b0` maps to the instruction view `0x002b0200` and the load view `0x200b0200`. The device and firmware were not run.

See also: [Crossfades between voice EQ profiles](xip-multi-eq-transitions.md).

See also: [Voice workspace requests and layout](voice-workspace-sizing.md).

## PCM format passed to the call plugin

The voice setup at `0x0c0fff6a` supplies the intermediate capture rate to `0x0c1002b8`, which forwards it to the Elevoc initialization path via `0x0c1003ac`. Both nominal call setups pass **16,000 Hz** for this rate. Inside RAM1, the preset initializer at `0x002b2e8e` calls `0x002b2c58` with that rate, **15 ms** and **four near-input channels**. This rate is after local rate conversion. It is not the Bluetooth CVSD rate or the local capture stream's 32 kHz; see [Call audio](call-audio.md).

The resolved descriptor at file `0x2065d4` points to the working format record `0x200cc5b8`, initialized at file `0x24253c`. Its sample-count halfword starts at **256**, and its duration byte starts at **16**. The normal initializer at `0x002b2cca..0x002b2ce2` updates duration and rate and calculates the count as `floor(rate × duration_ms / 1000)`; this changes the count to **240 samples per channel** for the 15 ms call setup. The nearby diagnostic, file `0x009b50..0x009bd4`, names format, rate, duration and channel fields. The initial PCM format field is `0x0200`; far and output channel counts start at **1** each and this setup does not overwrite them. The plugin checks rate (8 or 16 kHz), format `0x0200` and near input count 4 at `0x0020773a..0x00207758`. The logical channel counts do not identify physical microphones or prove a far-reference source.

## Six ordinary parameter records

After successful initialization, the wrapper reads a count and table pointer from `0x00a4dc..0x00a4e4`. Its 12-byte rows at `0x00a370..0x00a3b8` supply **(RAM pointer, byte count, module ID)** to the plugin's parameter callback at `0x002b2ede`. The row IDs also appear in the associated module descriptors. Known payload boundaries do not imply that every byte is read or that every stage ran in a particular call.

| Module ID | Nominal module | Exact payload extent in file | Verification |
|---|---|---|---|
| `0x020000` | LEC | `0x00a120..0x00a138`, 24 B | Constructor diagnostic names `lec`; setter `0x0c106924` checks size and reads the fields. |
| `0x010c00` | Scene processing | `0x00a3b8..0x00a3cc`, 20 B | Setter `0x0c1075d8` enforces 20 B and copies that size. |
| `0x031100` | CP beamformer | `0x00a08c..0x00a0f0`, 100 B | Matches the CP `bf_3mic_vpu` callback table. The [five directly consumed words](cp0-beamformer-stock-parameters.md) account for 20 B; 80 B remain opaque. |
| `0x042200` | CP noise suppression | `0x00a3cc..0x00a49c`, 208 B | Matches the CP `ns_3mic_vpu` callback table. The [postfilter gain and band inputs](cp0-postfilter-stock-gain-maps.md) account for 76 B; 132 B remain opaque. |
| `0x010b00` | Multi-EQ | `0x00a138..0x00a370`, 568 B | Setter `0x0c107154` accepts this extent; only the header and consumed profile prefixes are typed below. |
| `0x010800` | DRC | `0x00a0f0..0x00a120`, 48 B | Setter `0x0c105108` checks 48 B. See the [previously decoded DRC values](audio-gain.md). |

The LEC record stores one integer and five floats: **(1, 0.985, 0.985, −60, 0.95, 2)**. Its setter converts the fourth field from decibels to a linear amplitude, then passes that and the last two floats to its calculator. The 20-byte scene record stores **(1, 66, 800.0, 132, 8.0)** as u32, u32, f32, u32, f32; this pass does not assign physical units to its fields. The scene setter calls two RAM1 shims for the copy and subsequent clearing of working buffers: `0x0c1075e4` → `0x002b3014` and `0x0c1075f4` → `0x002b3010` through veneers. These are local memory operations.

## Actual multi-EQ settings

The payload's first two words are **(1, 1)**: nonzero module enable and nonzero profile-mix enable. The four profile builders are called at `0x0c1071a6`, `0x0c1071b8`, `0x0c1071ca`, `0x0c1071dc`. Each profile begins with three words: **enable 1, overall gain +8 dB, section count**. At `0x0c106566..0x0c106582` the loop reads 16-byte rows as **(type u32, gain i32, frequency i32, Q binary32)**, where gain and frequency are in dB and Hz. The type diagnostic names 0 **peak**, 1 **low shelf**, and 2 **high shelf**. The section count limits these reads; the allocation capacity of eight per profile is not the number configured.

| Stored profile; consumed file prefix | Sections in file order: (type, dB, Hz, Q) |
|---|---|
| A; `0x00a140..0x00a1bc`; 7 | (0,−10,150,1), (0,−8,600,1.2), (1,−4,750,1.2), (0,−4,2400,2.5), (0,+4,3000,2.5), (0,+3,3800,3), (2,−8,5500,1.2) |
| B; `0x00a1cc..0x00a238`; 6 | (1,−8,650,1.2), (1,−8,850,1.2), (0,−6,1850,3), (0,−6,2400,3), (0,+3,3500,2.5), (2,−8,5500,1.2) |
| C; `0x00a258..0x00a2d4`; 7 | (1,−8,500,1.2), (0,−8,150,1), (0,−8,250,1.2), (0,+6,2200,1.5), (0,+5,900,2), (0,−5,3800,3), (2,−8,5800,1.2) |
| D; `0x00a2e4..0x00a350`; 6 | (0,−8,150,1), (0,−5,600,1.2), (0,−3,2000,2), (0,+3,4000,2), (0,−6,5500,4), (2,−8,5800,1.2) |

For the ordinary process helper `0x0c106db8`, selector **0** uses D, **1** uses C and **2** chooses B directly if the second header word is zero. With the stored second word **1**, selector 2 mixes **A and B**, with weight **w** on B and **1−w** on A. The code at `0x0c106e40` writes the smoothed weight for a subsequent invocation; this mix uses the preceding weight. These internal profiles do not establish user-selectable modes, the profile active during playback, or a measured acoustic response.

## Reproduce

The checker lists 30 disjoint RAM1 spans: **884 bytes** of documented data and **212 bytes** of bounded opaque CP configuration held in RAM1. It also checks two veneer-backed RAM1 roots. Unused multi-EQ row slots are not included. Capstone checks disassembly only.

```sh
python3 analysis/verify_ram1_voice_dsp.py unpacked.bin
```
