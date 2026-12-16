# CP slot 0: noise-suppression spectral ratios

English | [Русский](cp0-voice-nominal-math.ru.md) · [Call PCM](call-audio.md) · [Slot-0 entry points](cp0-code.md)

Static trace for firmware **1.1.0.90**. The previously identified `ns_3mic_vpu` table points to the ordinary processing callback `0x0020722c`. These local complex bins and ratios do not identify physical inputs, establish bin frequencies, or describe an acoustic measurement.

See also: [CP0 local PCM reconstruction](cp0-local-audio-math.md).

See also: [CP0 voice filter literals](cp0-voice-filter-literals.md).

See also: [CP0 four-band RMS and held ratios](cp0-ratio-smoothing.md).

## The second comparison range is empty

The callback calls the flag helper at `0x00207334` → `0x00205e00` and stores its result in a byte at context +0x72 (`0x0020733c`). The helper passes the same two ranges for both complex vectors to the [complex RMS utility](cp0-audio-utilities.md): **4 through 12 inclusive** and then **17 through 15** (calls at `0x00205e28` and `0x00205e44`). It does not swap the last pair of bounds. At `0x00207fae`, the unsigned lower-than branch skips the entire accumulation loop for that pair. The divisor is the unsigned conversion of `15 − 17 + 1` modulo 2³²; it is positive, while the initial sum is zero. Both second-range results are therefore zero.

The first comparison is `RMS(second vector) / (RMS(first vector) + 1e-10f) > threshold` at `0x00205e4e..0x00205e62`. The second comparison at `0x00205e64..0x00205e78` uses the two zero results and the same epsilon. For ordinary finite values and a finite nonnegative threshold, the second comparison cannot set the flag; the first comparison can. The threshold is loaded through the helper's state, not inferred from the model.

## Three different magnitude limits and a history gate

For ordinary finite values, the callback computes **min(K, reference / (complex magnitude + ε))** at each of these sites. “Reference” denotes the local scalar buffer at module +0x128; it does not name a physical reference input.

| Loop | Limit K | ε (binary32) | What it writes |
| --- | ---: | ---: | --- |
| `0x002073b2..0x002073fa` | 2 | 1e-10 | One scalar per bin, using the count from the context. |
| `0x002072cc..0x0020732c` | 1 | 1e-10 | A scaled complex pair for each of **48 pairs** (192 bytes in the separate scalar reference buffer). |
| `0x002073fc..0x00207444` | 4 | 1e-8 | A new scalar per bin after the intervening helper calls, reusing the first loop's scalar output buffer. |

Before the third loop, the callback passes the first loop's scalars to the worker `0x00206278` from `0x0020738c`. On the worker's processing branch, `0x00206342..0x00206376` reads zero-based indices **3 through 31**: it computes their mean over 29 entries and counts values strictly greater than **0.4f**. The history writes at `0x00206586..0x00206592` require **mean < 0.25**, **count = 0** and a separate caller-supplied flag of zero (`0x00206516..0x0020651a`). The caller obtains that last flag from context byte +0x5c, not from the band comparison's +0x72 result. The enclosing noise-suppression method and actual settings are not inferred from this gate.

## Exact inline data

Offsets below are half-open in the unpacked image. The intermediate helper at `0x00205fc0` loads zero, 0.001f and 1e-20f; the last value is added to a denominator at `0x00206158`. The next worker loads zero, 0.4f, 1e-20f, 0.8f and 1e-7f directly from its own pool. These are separate from the callback's two epsilon words.

| Unpacked range | Bytes | Annotation |
| --- | ---: | --- |
| `[0x0232ec, 0x0232f8)` | 12 | `cp0-ns-intermediate-filter-literals` |
| `[0x0236ea, 0x0236ec)` | 2 | `cp0-ns-history-math-align` |
| `[0x0236ec, 0x023700)` | 20 | `cp0-ns-history-math-literals` |
| `[0x02456e, 0x024570)` | 2 | `cp0-ns-complex-ratio-align` |
| `[0x024570, 0x024578)` | 8 | `cp0-ns-complex-ratio-epsilons` |

The five spans add **44 typed bytes**, with no new walker roots and no overlap with existing instruction candidates. Reproduce with `python3 analysis/verify_cp0_voice_nominal_math.py unpacked.bin` (Capstone 5). The checker reads the known unpacked image; it does not run firmware.
