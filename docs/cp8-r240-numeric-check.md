# CP8: checking all 240 complex outputs against a direct transform

English | [Русский](cp8-r240-numeric-check.ru.md) · [Synthesis context](cp8-synthesis-rotations.md) · [Twiddle builder](cp8-dsp-code.md#rotations-window-and-overlap)

Do the recovered permutations, signs and stage scales fit together? With the stock 1.1.0.90 gather order, **all 240 outputs** of each of four synthetic inputs agree with a normalized forward discrete Fourier transform to within five integer units per component in this host calculation. Replacing only the gather order with the identity order raises the largest discrepancy for the mixed input from about 5 to **169,351**. This tests the interpretation of the arithmetic, not the output of the earbuds.

See also: [LHDC v5 transform with reconstructed coefficients](cp8-r240-twiddle-replay.md).

## What is joined

1. The 48 bytes at `[0x05a6d8,0x05a708)` give the base indices p. In order they are i + 4j + 16k, with i and j from 0 to 3 and k from 0 to 2 changing fastest. Each p gathers p + 48m for m from 0 to 4. Every input occurs once.
2. The [rounded fifth and complex product](cp8-radix5-input-normalization.md) and [symmetric outputs](cp8-radix5-symmetric-outputs.md) produce 48 groups of five. Each set of three groups feeds the [radix-3 combination](cp8-radix3-combination.md), giving 16 groups of 15.
3. The [two radix-4 merges](cp8-radix4-final-combination.md) combine four groups at a time: four groups of 60, then one of 240. The zero-flag sign convention is used. Each stage can be evaluated across disjoint blocks before advancing to the next stage.
4. The independent reference sums x[n] × exp(−2πink/240) over n and divides by 240. For each k the checker compares real and imaginary parts separately, then reports the largest absolute difference across all 480 components. It does not reorder the reference output.

## Numerical checks

| Synthetic input | Largest component difference |
| --- | ---: |
| Complex impulse at index 17 | 1.34452 |
| Constant complex pair | 4.00000 |
| Positive quarter-cycle tone | 2.00000 |
| Mixed signs from two deterministic integer sequences | 4.96605 |
| Mixed input again, **identity gather** as a negative control | 169350.66135 |

The tone peaks at bin **60**, not 180. The staged result there is (1048574, 0), versus ideal (1048576, 0). The constant input (1048576, −524288) produces (1048572, −524292) at bin 0. Rounded products and arithmetic shifts make the stages different from one exact division by 240.

Run `python3 -B analysis/verify_cp8_r240_numeric_check.py unpacked.bin`. The [checker](../analysis/verify_cp8_r240_numeric_check.py) first checks the image digest and all four instruction-based reports. It then uses **host** roots of unity at −2πk/240 scaled by 2³¹, rounded to nearest and clipped to signed 32-bit words. The stock generator instead starts from a widened binary32 angle constant and applies its own trigonometric routines and scale 2³¹−1. This test does not reproduce those words bit for bit. The differences above are results for four examples, not a universal error bound, a PCM fidelity test or a lossless-codec test. The negative control changes only the host index sequence. No firmware is modified or executed.
