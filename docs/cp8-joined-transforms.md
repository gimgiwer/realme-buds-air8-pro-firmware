# CP8: complete transform checks for 120 and 480 pairs

English | [Русский](cp8-joined-transforms.ru.md) · [Earlier 240-pair replay](cp8-r240-twiddle-replay.md) · [Layout by size](cp8-data-map.md)

The local fixed-point transforms for **120, 240 and 480 complex pairs** in stock 1.1.0.90 now each have a check from the input permutation through the last merge. In all three cases, every real and imaginary component of four synthetic examples comes within five integer units of the corresponding normalized direct Fourier transform. This tests the interpretation of the DSP code, not a decoded stream, bit-perfect playback or the availability of a listening mode.

See also: [LHDC v5 synthesis and the type-IV cosine transform](cp8-real-synthesis-dct.md).

See also: [LHDC v5 transform setup: stored factors and lengths](cp8-transform-factor-cursors.md).

## Five-pair groups

The 120-pair branch reads 24 base indices at file offset `0x05a6c0`; the 480-pair branch reads 96 at `0x05a708`. In either case let n = R/5. For each stored byte p the gather copies the five complex pairs numbered p, p+n, p+2n, p+3n and p+4n to consecutive slots. Each input pair is read once.

| R | Gather and initial arithmetic | Skipped literals and alignment | Remaining arithmetic |
| ---: | --- | --- | --- |
| 120 | `0x002025fc..0x00202952` | `[0x00202954,0x0020295c)` | `0x0020295c..0x00202b7a` |
| 480 | `0x002030d4..0x00203428` | `[0x0020342a,0x00203434)` | `0x00203434..0x0020366e` |

The [rounded fifth](cp8-radix5-input-normalization.md) multiplies each of the ten signed words by `0x19999999`, adds 2³⁰ and extracts bits 31–62. The first pair stays unrotated. The other four use the **same table entry 0** for a rounded complex product. Those results then feed the [five-way sums and differences](cp8-radix5-symmetric-outputs.md), with coefficient pairs n and 2n.

The checker builds an expression for each final word from register and temporary-slot dependencies. It checks the corrections that turn the unsigned product's high word into a signed one, the paired carry or borrow, and the separate biases on the cross terms. When comparing the ten expressions, it allows reordering inside a wrapping sum but never moves a term across a rounding step. This works for both compiled versions despite different registers and instruction ordering.

## Joining the stages

Each arrow below is an in-place operation on disjoint groups of the indicated output size. The orders follow the [three-way](cp8-three-way-merges.md), [two-way](cp8-radix2-combination.md) and [four-way](cp8-outer-radix4-merges.md) merges. The [240-pair path](cp8-radix4-final-combination.md) skips the two-way operation.

| R | Pairs per group after each stage | Rotation strides after the first stage |
| ---: | --- | --- |
| 120 | 5 → 15 → 30 → 120 | 8, 4, 1 |
| 240 | 5 → 15 → 60 → 240 | 16, 4, 1 |
| 480 | 5 → 15 → 30 → 120 → 480 | 32, 16, 4, 1 |

The host calculation uses the [reconstructed rotation words](cp8-r240-twiddle-replay.md) for the zero sign flag. For each output k the independent calculation sums x[j] × exp(−2πijk/R) over all inputs j and divides by R. It reads no permutation table and uses no staged butterflies. The table gives the largest absolute real or imaginary difference in integer units. The 240 column is the earlier replay, included for comparison.

| Input | 120 | 240 | 480 |
| --- | ---: | ---: | ---: |
| Complex impulse at index 17 | 1.36071 | 1.34452 | 1.62901 |
| Constant complex pair | 4.00000 | 4.00000 | 4.00000 |
| Positive quarter-cycle tone | 2.00000 | 2.00000 | 2.00000 |
| Deterministic mixed signs | 3.81053 | 4.96605 | 4.96062 |
| Mixed signs, sequential bases instead of the stored permutation | 257076.55522 | 169350.66135 | 124206.10565 |

The tone peaks at bins 30, 60 and 120 respectively with the same pair (1048574, 0). The identity-order control changes only the host gather, not the image. These maxima are not universal error bounds.

Run `python3 -B analysis/verify_cp8_joined_transforms.py unpacked.bin` for the [120- and 480-pair checker](../analysis/verify_cp8_joined_transforms.py) and `python3 -B analysis/verify_cp8_r240_twiddle_replay.py unpacked.bin` for the 240-pair column. Both validate the unpacked image before using it. Neither runs firmware.
