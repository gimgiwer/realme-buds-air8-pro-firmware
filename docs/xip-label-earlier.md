# Main XIP: audio diagnostic names and an ANC registry key

English | [Русский](xip-label-earlier.ru.md) · [Byte evidence](byte-evidence.md) · [Other XIP labels](xip-tables.md)

This pass types **318 bytes** of the **1.1.0.90** unpacked image. Fourteen NUL-terminated strings are loaded by checked MCU or CP instructions or referenced by checked thread/timer descriptors. One additional pointer shares the suffix of a stored string. File ranges are half-open and include only confirmed alignment between included strings.

| Unpacked file range | Bytes | Consumer |
| --- | ---: | --- |
| `0x19ea2c..0x19ea3f` | 19 | Hardware IIR coefficient diagnostic, `iir_coefs_generate`. |
| `0x19eb68..0x19ebbd` | 85 | `stereo_surround_init` plus the CP frame-reblocking playback and capture diagnostic names. |
| `0x19ecc0..0x19ecd4` | 20 | ANC assist initialization diagnostic. |
| `0x19ecf8..0x19ed16` | 30 | ANC assist worker diagnostic. |
| `0x19eda8..0x19edcf` | 39 | FIR leakage callback's null-result diagnostic tag. |
| `0x19ee10..0x19ee38` | 40 | Custom leakage callback's null-result diagnostic tag. |
| `0x19f07a..0x19f091` | 23 | Software multi-EQ parameter setter diagnostic. |
| `0x1a18d0..0x1a18e8` | 24 | `app_anc_assist`, `app_anc`, and the separately referenced `anc` suffix. |
| `0x1a19a8..0x1a19b1` | 9 | Name `QC_AMING` on a separate low-battery sound repeat timer. |
| `0x1a1aac..0x1a1ac9` | 29 | Two thread names: `app_thread` and `app_audio_thread`. |

See also: [XIP codec HAL audio labels](xip-codec-hal-labels.md).

See also: [XIP local ANC and audio worker labels](xip-anc-worker-labels.md).

## Same bytes, two uses in ANC

The thread descriptor at file `0x205a50` points to the full `app_anc` name at `0x1a18e0`. The module registrar instead loads the pointer at `0x0c0f719e` and passes it at `0x0c0f71ac`: this pointer targets **four bytes later**, at `0x1a18e4`, spelling `anc`. The registrar saves it in the runtime table at `0x200e7204`.

The FIR and custom leakage callbacks load that same suffix at `0x0c0f7af2` and `0x0c0f7de2`. The lookup uses a C-string comparison at `0x0c0f61da` and reads the matched row's word at +4 via `0x0c0f61e6`. Thus this suffix is a lookup key, unlike the longer callback tags loaded at `0x0c0f7b00` and `0x0c0f7ef2` just before their shared null-result diagnostic. The key and the full thread name are two references into the same bytes, not two stored copies. This proves neither that the callbacks ran nor that they reported seal quality. See [the leakage analysis](hearing-and-ear-scan.md) and [the shared diagnostic](xip-label-neighbors.md).

## What the other names establish

- **Spatial and frame reblocking:** The spatial initializer reaches its `stereo_surround_init` diagnostic at `0x0c0df49a` on the checked pair of stack arguments (1, 2). The text refers to AP+CP under stereo mode; this specific branch is not a blanket claim about all spatial support. The following two names are loaded by CP at `0x00209946` (playback) and `0x002098cc` (capture). Both are diagnostics in the PCM frame adapter, not wireless codec names. [Spatial path](spatial-audio.md) · [CP frame adapter](cp0-tail.md)
- **Two EQ paths:** `iir_coefs_generate` at `0x0c0ad922` is a diagnostic argument in the hardware filter-type selector. `ele_multi_eq_set_param` is loaded at `0x0c10715e` by a separate software setter that checks size `0x238`. The two strings do not establish which filters a playback session enables. [Hardware coefficients](eq-coefficients.md) · [Software multi-EQ](xip-peripheral-literals.md)
- **Battery and workers:** `QC_AMING` is referenced by the timer descriptor at file `0x205e64`. Its callback supplies 2,000 to the timer helper, then requests sound `0x4a`. That is a separate repeat path, not the cadence of all low-battery warnings. The ordinary application and audio thread names are passed through separate descriptors at file `0x206008` and `0x206520`. They do not name a single shared mailbox. [Power prompts](power-prompts.md) · [Audio mailbox](runtime-dispatch.md)

Run `python3 -B analysis/verify_xip_label_earlier.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_label_earlier.py) validates the digest, text extents, descriptor references, literal loads and the exact shared suffix, without executing the firmware.
