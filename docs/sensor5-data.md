# Sensor segment 5: DSP windows, filter initialization and diagnostics

[Русский](sensor5-data.ru.md) · [Firmware map](firmware-map.md) · [Sensor DSP](sensor-dsp.md)

Static evidence from the unpacked **1.1.0.90** image. File intervals are half-open. The load base for sensor segment 5 is `0x202e0140` at file offset `0x1fa36c`; instruction addresses are even Thumb execution addresses in segments 0 and 4. This pass adds 60 non-overlapping data spans (4,310 bytes), not code roots or a full classification of the segment.

## Window selection

The selector `0x004d1d2c` takes transform length `N`, hop length `H`, and an output pointer for a scale flag. Eleven `(N,H)` branches return seven distinct coefficient pointers. The flag is a normalization exponent, not a hop or an arithmetic shift applied directly to each stored word. At the observed event constructor call `0x004c8916`, the code loads a signed halfword at `0x004c8974`, multiplies by binary32 `2^-15`, then multiplies by `1 / sqrt(1 << flag)` (`0x004c8924..0x004c8940`, `0x004c8982..0x004c8986`). It consumes indices `0..N/2` inclusive and mirrors the rest of the full window (`0x004c8948..0x004c8974`).

| Transform length | Hop → table address / flag |
| ---: | --- |
| 128 | 60 → `0x202e0fc2` / 0; 64 → `0x202e0c3c` / 0 |
| 256 | 60 → `0x202e1044` / 1; 64 → `0x202e0cbe` / 1; 120 → `0x202e1044` / 0; 128 → `0x202e0cbe` / 0; 160 → `0x202e1146` / 0 |
| 512 | 120 → `0x202e1248` / 1; 128 → `0x202e0dc0` / 1; 240 → `0x202e1248` / 0; 256 → `0x202e0dc0` / 0 |

| Unpacked range | Address | Signed 16-bit stored values | Selector return blocks |
| --- | --- | ---: | --- |
| `[0x1fae68, 0x1faeea)` | `0x202e0c3c` | 65 | `0x004d1d52` |
| `[0x1faeea, 0x1fafec)` | `0x202e0cbe` | 129 | `0x004d1de0/0x004d1e20` |
| `[0x1fafec, 0x1fb1ee)` | `0x202e0dc0` | 257 | `0x004d1d72/0x004d1db4` |
| `[0x1fb1ee, 0x1fb270)` | `0x202e0fc2` | 65 | `0x004d1dc4` |
| `[0x1fb270, 0x1fb372)` | `0x202e1044` | 129, [previously typed](sensor-wind-event.md) | `0x004d1e10/0x004d1e30` |
| `[0x1fb372, 0x1fb474)` | `0x202e1146` | 129 | `0x004d1d98` |
| `[0x1fb474, 0x1fb676)` | `0x202e1248` | 257 | `0x004d1df0/0x004d1e00` |

For example, the `(128,64)` half-window matches `round(32767 * sin(pi*i/128))` at all 65 stored indices. The `(128,60)` and `(512,240)` arrays instead begin with 9 and 33 zeros respectively and flatten to 32767 near their end. The `(256,64)` call can reuse the `(256,128)` data with the flag set to 1. This describes the selector's capabilities, not proof that all configurations run on the product. The previously traced event caller uses **(256,120)**, flag 0.

## Filter initialization

- **Optimal transfer-function path:** `0x004c16b6..0x004c16c6` copies exactly `0x1ec` bytes from `0x202e02b8`, unpacked `[0x1fa4e4, 0x1fa6d0)`, to a local buffer. Calls from `0x004c16d2`, `0x004c16e2` and `0x004c16f2` pass the same buffer to filter constructor `0x00557500`, yielding three separate contexts. Its initializer `0x0054aaac` takes a three-word header (third word: section count, loaded at `0x0054ab12`), then advances by 24 bytes per section at `0x0054ac12`. The shipped header is `[0, 0, 6]`. The six populated records have low-byte types `[2,2,3,3,3,3]`, frequencies `[4000,4000,200,200,100,100]` and the same binary32 word `0x3f34fdf4` in the field three words into each record. The frequency is checked against the sample rate (`0x0054ac44..0x0054ac60`). The other fourteen record slots are all zero in the copied block. They are storage in the preset, not additional configured sections.
- **FIR setup:** the `MOVW/MOVT` at `0x004c3b6a/0x004c3b6e` loads `0x202e0744`, unpacked `[0x1fa970, 0x1fa9c0)`. Calls `0x004c3b80/0x004c3b9a` pass the same coefficient pointer to `0x00541744`, with four sections and separate 64-byte state buffers. The initializer stores the count and pointer and clears `4 * 16` bytes of state. These 20 binary32 values are four five-word section rows, not the [160-tap LMS state](sensor-fir.md) or an identified user EQ preset.

## FFT factor order

`[0x1fae58, 0x1fae68)` at `0x202e0c2c` holds the four 32-bit integers `[4, 2, 3, 5]`. The factor search constructs the pointer at `0x004cdcca/0x004cdcde`, selects a word with the index scaled by four at `0x004cdcfe..0x004cdd02`, then tests divisibility (`0x004cddac..0x004cddb6`). For later candidates, the loop uses `previous + 2` rather than reading arbitrary words after these four. This is a fixed search order, not a list of supported transform lengths. It belongs to the event FFT family, separate from the [320-point FIR path](sensor4-modes.md#factor-based-fft-worker).

## Referenced diagnostics

The 51 new NUL-terminated spans are each checked against at least one Thumb reference. They label code, not additional functions or stored mode settings. Selected examples:

| Unpacked string start | Thumb reference | What it labels |
| --- | --- | --- |
| `0x1fa3dc`, `0x1fa3fc` | `0x004c0e62`, `0x004c0e4e` | FIR order/length diagnostic and coefficient-set timeout |
| `0x1fa4ce`, `0x1fa6d0` | `0x004c17b8/0x004c17be`, `0x004c2fb2/0x004c2fba` | `anc_optimal_tf_create`, `anc_ff_fir_lms_create` |
| `0x1faa2b`, `0x1faa7d` | `0x004c9028/0x004c902c`, `0x004c91e6/0x004c91ee` | Separate wind and noise state diagnostics |
| `0x1fabca`, `0x1fabef` | `0x004c9f18/0x004c9f1c`, `0x004cb2a8/0x004cb2ac` | Real-transform allocation and in-place FFT diagnostics; the first contains a Kiss FFT label, which does not establish a source revision |
| `0x1fae43` | `0x004cce52/0x004cce60` | `wind_identify_reset` |
| `0x1fb699`, `0x1fb6af`, `0x1fb6c5` | `0x004d1e54/0x004d1e5c`, `0x004d1e84/0x004d1e8c`, `0x004d1e6c/0x004d1e74` | Half-window size-specific diagnostic names |

The exact span and reference checks are in [verify_sensor5_data.py](../analysis/verify_sensor5_data.py). Six new window arrays account for 1,804 bytes, two filter initialization spans 572, the radix table 16, and the 51 diagnostic strings 1,918. Padding between strings and other unproven bytes remain unclassified.
