# Hearing test, compensation and ear-canal scan

English | [Русский](hearing-and-ear-scan.ru.md) · [Firmware analysis](firmware-analysis.md) · [EQ records](eq-coefficients.md)

In **1.1.0.90** three paths use different dimensions. The hearing test (HD) generates **six tones**. Hearing compensation (HC) converts **six responses to five EQ values** per group. The ear-canal scan (ECD) can produce **six parameter triples per side**. The scan has a dedicated audio stream and peer messages. This is not evidence that the same procedure runs in the background for eartip fit, seal or leakage detection.

See also: [Hearing test tone synthesis and fades](xip-hearing-tone-renderer.md).

See also: [Ear scan spectrum and averaging](xip-ear-scan-spectrum.md).

See also: [Hearing compensation: gain limits and class selection](xip-hearing-compensation-gain-policy.md).

## Corrected entry points

All addresses below use the main MCU Thumb view for code and the data view for constants. File offsets refer to the unpacked image. Each routine has a direct caller and loads both a version string and a log format naming the algorithm. These labels support the association, not a reconstruction of the original function signatures.

| Log label | Entry | File | Call | Version / format loads | Version |
| --- | ---: | ---: | ---: | ---: | --- |
| `aeq_hd_init` | `0x0c0933f4` | `0x07b3f4` | `0x0c0937d2` | `0x0c0933fc/fe` | `OPLUS_REALME_HD_V2.6.5` |
| `aeq_hc_init` | `0x0c0937f0` | `0x07b7f0` | `0x0c08ad02` | `0x0c093814/16` | `OPLUS_REALME_HC_V2.6.5` |
| `aeq_ecd_init` | `0x0c093d18` | `0x07bd18` | `0x0c0928cc` | `0x0c093d1a/1c` | `OPLUS_REALME_AEQ_V2.2.12` |

All three banners end in `@2024-11-25-11-00!`. That is library metadata, not the OTA release date. The previously listed `0x2c093f40` corresponds to the second halfword of a 32-bit instruction starting at `0x0c093f3e`. The old `0x2c094420` maps to a halfword store in a copy loop. Both are inside the later ECD processing code.

## HD: how the tone is generated

The setup at `0x0c093174..0x0c093198` copies six calibration floats from `0x200c8cac` (initialized data, file `0x23ec30`), resets the generator and supplies 500 and −128. The image defaults round to **−65.9, −61.7, −59.8, −58.7, −59.1, −54.8**. These are software parameters, not measured sound pressure.

- The stream descriptor at `0x0c0931e0..0x0c093218` supplies 48,000 and the Thumb pointer `0x0c0930b1`. Its callback divides the byte count by four and calls `0x0c093630`.
- At `0x0c093408..0x0c09345e`, 500, 1000, 2000, 4000, 6000 and 8000 Hz select steps **1, 2, 4, 8, 12, 16**. Unsupported frequencies take a diagnostic path with step 1. The signed 16-bit table at `0x2c1d9220` (file `0x1c1220`) matches `round(32768 × 0.707 × cos(2πi/96))` for all 96 entries. Advancing by the selected step modulo 96 at 48 kHz reproduces those frequencies.
- The gain path at `0x0c093524` selects the matching calibration float. The operands before the math call at `0x0c09356a` are 10 and `(cur_amp_dB + calibration) / 20`, consistent with dB-to-amplitude conversion. The renderer also ramps a separate envelope. Reset sets its denominator to 1152, clears the phase index, envelope and call counter. The target switches from 1152 to 0 at counter 32, and the counter wraps after 63. These are callback counts, not seconds.

## HC: why the diagnostic range is misleading

At `0x0c08ace0..0x0c08ad0c` a loop takes 12 signed bytes at a stride of three, expands them to 32-bit words and calls the HC routine twice, each time with six inputs. It compares the original values for equality, then replaces them in place:

```text
signed input: -55 -49 -41 -35 -25 -19 -11  -5   3   7  13  17
table index:    0   1   2   3   4   5   6   7   8   9  10  11
```

An unrecognized input logs a diagnostic and maps to 0. Although a log string says `[0,9]`, the lookup comparisons at `0x0c0938ca/0x0c09391e/0x0c09396a/0x0c093994` use **11** as the inclusive upper bound. These indices are distinct from the **0, 1 or 2** stored as `Hear_Comp_Level` at `0x200d6c70` and read by `0x0c0937e4`.

For mapped inputs `x0..x5`, the five indices are `x0, x1, x2, floor((x3+x4)/2), x5`. If the largest of the three middle indices exceeds 5, the two outside indices are halved with integer truncation. Four 12-float tables start at `0x200c8cdc/0x200c8d0c/0x200c8d3c/0x200c8d6c`; outputs 1 and 2 share the second table (zero-based). The checker prints all four.

Before choosing the class, `0x0c0939bc..0x0c093a42` subtracts 2 from all five gains if their mean is greater than 6 or their maximum is at least 9. It then caps each gain at 12 without applying a lower bound. Neither correction changes the result for valid indices into the four unmodified tables: all 48 entries lie between 0.5 and 3. Equality for the override below refers to the six original signed words, not their replacement indices.

For unequal inputs the final class follows the largest of the first output, mean of the three middle outputs, and last output, in that order. Ties favor the earlier group. The equal-input branch at `0x0c093ac8` instead writes **[1.5, 0, 0, 0, 2]** and class 2. That class is a shared halfword, not a pair of separately retained results.

The caller copies 80 bytes from `0x2c1d8520` (file `0x1c0520`) into `0x200c83a4`. Its five 16-byte records contain frequencies **600, 1200, 2400, 4800, 8000 Hz** and types 0, 1, 1, 1, 2. At `0x0c08ad1e..0x0c08ad34`, a side-dependent branch chooses between the two five-float outputs and writes each selected value at record offset `+4`. The tone frequencies differ from the EQ centers. The [playback compensation path](hearing-compensation-playback-eq.md) shows when the five live rows can be added to the primary EQ parameters.

## ECD: two measurement windows and a reference curve

1. **Streams.** The setup at `0x0c0927e0` initializes ECD and builds two descriptors with rate 32,000. The callbacks are `0x0c09257c` (queue path with `ear_scan_decode_sbc_frame` diagnostic) and `0x0c092298` (analysis). The latter splits two interleaved 32-bit lanes. The second feeds the analysis buffer at byte offset `0x200` after scaling; the previous half is retained separately from the windowed data. The physical microphone routing is unresolved.
2. **Transform.** The 256-point window starts with an implicit zero. All 255 remaining binary64 words at `0x2c1d89e8` match the binary32-rounded values of `0.5 × (1 − cos(2πi/255))` for `i = 1..255` (symmetric Hann). The FFT setup passes 256 at `0x0c092992`. After the transform at `0x0c09237e`, the second output word moves to the last position. Helper `0x0c093e3c` squares the two endpoints individually and sums pairs of squares for the 127 interior bins. It takes the square root, calls a math helper, multiplies by 20 and updates a spectrum with `0.985 × previous + 0.015 × current`.
3. **Timing.** The counter at `0x200d5f8c` starts at zero. Unsigned comparisons at `0x0c0923b8..0x0c0923d0` use the **old** value: 200–699 and 1075–1574 inclusive feed distinct arrays. Each window contributes 500 updates. When the **incremented** count reaches 1576, the code averages corresponding values across 129 bins. These are processing updates; elapsed time was not measured.
4. **Difference.** Routine `0x0c092f90` copies 516 bytes from `0x2c1d87dc` into `0x200d5d2c` via a temporary buffer. The last reference float is negative infinity. At `0x0c092468`, the call to `0x0c093edc` passes the measured mean and this reference. The processing path computes **reference − measurement**, replaces the endpoints with adjacent values and smooths interior bins using a five-point mean. It searches bins **7–84** (875–10,500 Hz at 125 Hz per bin). For finite values, if the interval does not contain both signs, it clears all three six-word outputs and returns 1.0.
5. **Selection.** Positive and negative regions have mean thresholds of +0.15 and −0.15. If more than six candidates remain, a helper at `0x0c093bbc` ranks absolute magnitudes. The output conversion at `0x0c094554..0x0c0945a2` uses `bin × 32000 / 256`. Records have a gain-like value limited to ±2, a frequency and a Q-like value. For frequencies strictly between 500 and 12,000 the last value is limited to 2–6. At either boundary the last value becomes zero; outside the interval the frequency is also zeroed. The [gain limit is independent](xip-ear-scan-local-eq-row-limits.md): zeroing frequency and Q does not erase the gain.

## What passes between the earbuds

The three records are 33 bytes apart. Each has a name pointer and two odd Thumb pointers. The table shows the second callback, with the Thumb bit cleared, and the routine to which it branches. Names share the prefix `APP_IBRT_HEARID_EAR_SCAN_`.

| File | ID | Suffix | Callback → target |
| ---: | ---: | --- | --- |
| `0x2054a9` | `0x8112` | `CHECK_CMD` | `0x0c0f2774 → 0x0c092edc` |
| `0x2054ca` | `0x8113` | `START` | `0x0c0f276c → 0x0c092efc` |
| `0x2054eb` | `0x8114` | `RESULT_CMD` | `0x0c0f2694 → 0x0c092f30` |

The start handler conditionally enters stream setup. The result path packs **six 12-byte triples** at `0x200d6ba4` or `0x200d6bec` and passes **72 bytes** with ID `0x8114` at `0x0c0924ea` or `0x0c09252a`. The peer handler copies into the opposite slot. When the state checks allow it, `0x0c092ce4` concatenates 72 + 72 bytes. The next routine, `0x0c08bdec`, expands that 144-byte input into **12 × 16-byte records** at `0x200c83f4`, setting byte 0 to 1 and copying the three words to offsets 4, 8 and 12. This distinguishes the inter-earbud payload from the local EQ layout. The scan-specific messages do not establish that HD and HC use the same synchronization path.

## Leakage: a separate scalar measurement

The callback named `voice_assist_fir_anc_open_leak_peocess` at `0x0c0f7af0` gets the `anc` result and checks for a null pointer. On the non-null path it returns zero without calculating an energy ratio. A string at `0x2c212d6a` mentions `ff_energy/fb_energy`; this alone does not connect the ratio to that callback. Both callback names here preserve the firmware spelling.

The callback named `voice_assist_custom_leak_detect_peocess` at `0x0c0f7de0` processes **one scalar over time**, not ten spectral bins:

1. Status byte `+0xb0` values 0 and 3 skip the update. Every 25th eligible call, `0x0c0f7ec4..0x0c0f7eee` stores the absolute value of the float at `+0xac` multiplied by 100,000, then clears the interval counter.
2. The loop at `0x0c0f7e1e..0x0c0f7e28` sums ten stored floats and divides the sum by ten just after the loop. A full block takes 250 eligible calls starting with both counters at zero. Block means go into slots 0, 1 and 2 at `0x200f6d00`; the write index saturates at 2.
3. Status 2 takes the mean of **slots 1 and 2 only**, then resets the slot index. This branch does not check for three complete blocks. The first such report after the report counter is cleared converts that mean to a signed integer by truncation. At `0x0c0f7eaa..0x0c0f7ebe` a strict comparison passes 1 to `0x0c07446c` if the integer exceeds **39,999**, otherwise 0. The comparison uses the mean, not the separate quotient computed at `0x0c0f7e80`. This does not establish which value the app displays as a good fit.

The threshold result is one input to a separate reporting path. The filter at `0x0c07446c` accepts only 0 or 1 and forwards it to `0x0c08a0c8`, which stores the byte at `0x200d39d1`. A second handler at `0x0c08a074`, reached from `0x0c081792`, writes its value to `0x200d39cd`. Initialization sets both to sentinel **7**. The merge paths test the sentinel in both slots and use `0x0c07f78c` to decide argument order. If its result stays stable across the two reads, 0 passes the local value first; a nonzero result passes it second. This getter reads the saved GPIO-side selector; it does not identify a physical left or right earbud. At `0x0c08b770` the pair occupies zero-based positions 7 and 9 of a **10-byte** result buffer sent to the reporting helper. This traces the result as far as the firmware report, not the app’s good/poor labels.

## Reproduce

```sh
python3 analysis/verify_hearing.py unpacked.bin
```

The [checker](../analysis/verify_hearing.py) verifies the digest, diagnostic pairs, selected branches, tables, waveform, window, result packing and leakage counters. It does not execute the image or demonstrate calibration accuracy, live Bluetooth traffic or user-visible availability.
