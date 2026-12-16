# CP8: replaying the generated twiddles in the 240-pair transform

English | [Русский](cp8-r240-twiddle-replay.ru.md) · [Earlier check with ideal roots](cp8-r240-numeric-check.md) · [CP8 phase and rounding](cp8-generated-twiddles.md)

The local arithmetic reconstructed from stock 1.1.0.90 generates a slightly different complex table than the earlier ideal-root reference. In the 240-pair case, **477 of 480 scalar words differ**. With the mixed synthetic input this changes **28 of 240 output pairs**, by at most one integer unit in a component. This is a calculation on a computer, not a readout from a running earbud.

See also: [LHDC v5 two-way merge at lengths 120 and 480](cp8-radix2-combination.md).

## Three comparisons

1. **Reconstructed kernels versus host math, same angles.** The checker uses the stored constant and the observed order (j × constant) / R with the state flag zero. It applies the [binary64 reduction](ram2-f64-medium-angle-reduction.md) and [sine and cosine polynomials](ram2-f64-trig-kernels.md), then scales by 2³¹−1, adds 0.5 and takes the floor. A separate call to the host math library at the same angles gives the same rounded integer pairs for all three sizes. That does not imply equality of the intermediate floating-point results. An independent 48-term Taylor series for each component at 80 decimal digits also reproduces all 840 integer pairs. For R = 120, 240 and 480 the exact phases are −878453j divided by 2²⁴, 2²⁵ and 2²⁶, respectively: the stored numerator 13176795 and each size share the factor 15.
2. **Reconstructed table versus ideal roots.** The earlier reference used mathematical −2π approximated in host binary64 and scale 2³¹, not the widened binary32 angle and 2³¹−1 scale. For R = 240 the largest absolute scalar difference is 373 units. For instance, j = 60 gives (−94, −2147483647) rather than (0, −2147483648). At j = 120 the second component is 188 instead of 0.
3. **Joined transform versus a direct DFT.** The checker passes only the R = 240 table through all four stages, leaving the firmware gather order and the four synthetic vectors unchanged. The direct normalized DFT uses no stage code or permutation.

## Counts and results

The columns below count angles sent directly to the kernels, reduced in one pass, or reduced in two passes. No checked angle needs the third refinement. Each row accounts for the complete table for that size.

| Pairs R | Direct | One pass | Two passes |
| ---: | ---: | ---: | ---: |
| 120 | 16 | 101 | 3 |
| 240 | 31 | 206 | 3 |
| 480 | 61 | 416 | 3 |

| Input | Changed pairs versus ideal-root run | Maximum component difference versus direct DFT |
| --- | ---: | ---: |
| Shifted impulse | 0 | 1.34452 |
| Constant | 0 | 4.00000 |
| Positive quarter-cycle tone | 0 | 2.00000 |
| Mixed | 28 | 4.96605 |

The same worst-case values as in the earlier check do not imply identical outputs. For example, bin 8 of the mixed input changes from (−34733, 5226) to (−34734, 5226). This is not a general error bound or an audio-quality or lossless test.

Run `python3 -B analysis/verify_cp8_r240_twiddle_replay.py unpacked.bin`. The [checker](../analysis/verify_cp8_r240_twiddle_replay.py) validates the image and the component reports, and prints SHA-256 values for the calculated little-endian pairs. Those hashes describe this host replay, not bytes stored in the OTA. No code roots or data ranges are added; firmware is never run.
