# Main MCU XIP after sensor_hub: Opus data tables

English | [Русский](xip-post-sensor.ru.md) · [Voice audio path](voice-audio.md) · [Byte evidence](byte-evidence.md)

In **1.1.0.90**, **22,102 bytes across 52 disjoint spans** in the unpacked interval `0x1fe210..0x2064e4` are now identified as Opus data. The spans exclude gaps and padding. Addresses explicitly called *file* are offsets into the unpacked image. This is not a classification of the full interval.

The fixed-point arrays match bytes from the [official Xiph Opus 1.3.1 release archive](https://downloads.xiph.org/releases/opus/opus-1.3.1.tar.gz) after packing the source integers in firmware little-endian widths. Archive SHA-256: `65b58e1e25b2a114157014736a3d9dfeaad8d41be1c8179866f144a2fb44ff9d`. Function and data references in this **firmware** independently establish key consumers. Matching those arrays does **not** identify the exact fork, package build, compiler or source version of the entire linked library. The separate `1.0.0.6` string is the local Opus wrapper label described in the voice-audio report.

## CELT mode, permutations and transform tables

The entry at `0x0c0c7018` tests 48,000 Hz and checks for sizes 960, 480, 240 or 120 by shifting the requested size. Its successful path returns `0x2c219280` at `0x0c0c704e` or `0x0c0c7058`. The caller at `0x0c0bf2ee` stores this pointer in its working state at `0x0c0bf31e`. This is the **internal CELT mode**, not evidence that the [16 kHz microphone capture](voice-audio.md) runs at 48 kHz or uses every table for each recording.

| Unpacked range | Confirmed contents |
| --- | --- |
| `0x201280..0x2012e4` | 100-byte mode record: 48,000 Hz, overlap 120, 21 bands, band allocation and window pointers, MDCT length 1,920, maximum shift 3, four FFT pointers and pulse-cache pointers. |
| `0x2012e4..0x2013d4` | Four 60-byte FFT records for sizes 480, 240, 120 and 60. Each points to its own permutation and the same twiddle table. Architecture-override pointers in these records are null. |
| `0x2013d4..0x201b54` | 480 complex Q15 FFT twiddles (960 signed halfwords), an exact match to the fixed-point reference. |
| `0x200470..0x201280` | 1,800 signed MDCT twiddle halfwords, 3,600 bytes. |
| `0x1ffbac..0x1ffc24`, `0x1ffcf8..0x1ffde8`, `0x1ffde8..0x1fffc8`, `0x1fffc8..0x200388` | Each list is a permutation of all indices for its configured FFT size. Coefficient/record ordering uses the address ranges, not numeric FFT-size order. |

Other verified CELT spans include bit allocation, pulse cache, window, band boundaries, energy probabilities and prediction coefficients. Separately, the top-level encoder's FEC, bandwidth and rate arrays are at `0x1fe230..0x1fe364`: the FEC array is loaded at `0x0c0b8c74` and the rate table at `0x0c0b6302`. These constants are not measured rates or proof of a particular connection setting.

## CELT pulse-vector counts

The code loads the row-pointer table at file `0x1fe540..0x1fe57c` from `0x0c0c4688` and `0x0c0c4740`. The count block at `0x1fe57c..0x1ff95c` contains **1,272 unsigned words**. These bytes match the reference's shorter count-table variant rather than its 1,488-word alternative; this observation does not report a global build flag.

For row n, the stored part starts at index k = n. Reconstructing the table from U(0,0)=1 and zero everywhere else on either axis gives all 1,272 values exactly, using U(n,k)=U(n−1,k)+U(n,k−1)+U(n−1,k−1). The 15 relocated pointers account for the firmware's indexing convention. This verifies combinatorial counts, not a physical audio effect.

## SILK codebooks and resampling data

The two 40-byte line-spectral-frequency codebook descriptors at `0x202ba4..0x202bcc` and `0x2033e0..0x203408` are referenced at `0x0c0d2544` and `0x0c0d2552`. The code selects one pointer and stores it at context +0x254. Both hold **32 first-stage vectors**; their orders are **10 for the narrow/medium-band record** and **16 for the wideband record**. Each points to eight matched arrays covering first-stage vectors/weights, prediction, second-stage selection and probability/bit/minimum-spacing data.

Exactly matched arrays elsewhere in the annotated spans include pitch lag, resampling, gain and pulse-shell distributions. Two examples: the references at `0x0c0d67da` and `0x0c0d67fe` install resampler coefficient pointers, and `0x0c0d75e4` through `0x0c0d7628` load the four shell table bases within `0x203750..0x2039b0`. These identify stored codebooks; they do not prove which bitrate, bandwidth or encoder submode is selected in a live session.

## Reproduce

Run `python3 -B analysis/verify_xip_post_sensor.py unpacked.bin --ranges` with Capstone 5. The [checker](../analysis/verify_xip_post_sensor.py) prints all 52 exact half-open ranges, validates their hashes and static reference/record anchors, checks FFT permutations and regenerates the count table mathematically. No source download or execution is needed by the checker.
