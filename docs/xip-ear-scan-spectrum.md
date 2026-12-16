# Main XIP ear-scan spectrum formation

English | [Русский](xip-ear-scan-spectrum.ru.md) · [Ear scan and hearing-test overview](hearing-and-ear-scan.md) · [Separate HD tone generator](xip-hearing-tone-renderer.md)

Static evidence for stock firmware **1.1.0.90**. This report follows only the local ECD analysis calculation, not the HD beeper, HC playback EQ, or the logic that interprets the resulting spectrum. It does not identify a physical input, assess hearing, predict eartip fit, or report a measurement from a device.

See also: [Upper RAM: real FFT and mirror arithmetic](upper-ram-real-fft-forward-fold.md).

See also: [Ear scan: smoothing and mixed signs](xip-ear-scan-spectrum-smoothing.md).

## Which sample word enters the transform

The stream setup loads odd callback pointer `0x0c092299` at `0x0c092a04` and stores it in the stream record at `0x0c092a08`. The callback at `0x0c092298` separates each pair of 32-bit words. Both raw lanes are stored, but only the **second** word in each pair supplies the numerical input followed here. At `0x0c0922ec..0x0c092308` it converts that word as signed to binary64, divides by the exact double **8,388,607** (bit pattern `0x415fffffc0000000`), then rounds to binary32 before saving to the upper half of the 256-word frame. The denominator is not 8,388,608; for example, synthetic input 4,194,304 rounds to binary32 word `0x3f000001`, slightly above 0.5.

For the ordinary 128-pair processing case, the upper 128 words are the current contribution. The lower 128 are the retained previous contribution. At `0x0c09230e..0x0c092342` the code widens each binary32 sample to binary64, multiplies by the corresponding binary64 Hann word and rounds the product back to binary32. Sample 0 uses an implicit zero coefficient. The following 255 coefficients are the [already mapped symmetric Hann](hearing-and-ear-scan.md#ecd-two-measurement-windows-and-a-reference-curve). The ordinary continuing path at `0x0c0923f0..0x0c092414` rebuilds the next lower half from the saved raw second lane using the same divisor. In particular it does not carry the already windowed upper-half values into the next window.

## Packed words and 129 level values

The 256-point real transform call at `0x0c09237e` uses the ordinary configured separate output buffer. The adapter at `0x0c092386..0x0c0923b0` preserves packed word 0 as DC, moves packed word 1 to the last position, and copies words 2 through 255 between them. The 256 reordered words therefore consist of one DC value, 127 pairs and one Nyquist value. This is a layout step, not a rescaling.

The direct calls at `0x0c0924fc` and `0x0c092510` enter `0x0c093e3c`. It writes one square at each endpoint and, for each interior pair in order, first rounds the second component's square, then adds the first component's square with fused multiply-add. The endpoint destinations are indices 0 and 128 of the same 129-word power scratch. At `0x0c093e90..0x0c093eae` it takes the square root, calls `0x0c1b5810` → `0x002b9b34` and multiplies by 20; the level overwrites that bin's power scratch. The RAM2 routine is base 10: its range reduction uses log10(e) and the two stored parts of log10(2) at `0x002b9bea..0x002b9bfe`. The finite positive case is thus **20 × log10(sqrt(power))**, with binary32 arithmetic. There is no separate floor or epsilon added to the power on this path.

```c
float power = endpoint ? f32(x * x) : fmaf(x, x, f32(y * y));
float level = f32(20.0f * local_log10f(sqrt_f32(power)));
scratch[k] = level;
history[k] = fmaf(history[k], keep, f32(level * add));
```

Here `f32` denotes a separately rounded binary32 operation. `keep` and `add` are the stored binary32 words `0x3f7c28f6` and `0x3c75c28f` (about 0.985 and 0.015). At `0x0c093eb2..0x0c093ec0` the fresh contribution is rounded separately, and the retained contribution is fused with it. The history is not the scratch just overwritten by the instantaneous level.

## Two independent histories, then one average

There are two 129-float history buffers, zeroed separately at `0x0c0928fc..0x0c092920`. The old counter at `0x200d5f8c` selects history A for 200–699 and B for 1075–1574, both inclusive. These are separate groups of 500 **exponential updates**, not 500 unweighted additions. Outside those intervals this callback does not update either history. At incremented count 1576 it replaces A with the pointwise binary32 result **0.5 × (A + B)** at `0x0c09242a..0x0c09244c`; it does not take a uniform arithmetic mean of 1,000 spectra. The existing [ear-scan write-up](hearing-and-ear-scan.md) follows the use of that result. The counts do not give measured time.

In an isolated synthetic example the pair (3,4) gives power **25**. With an already computed **20.0** level repeatedly supplied to the history update from zero, the first update gives `0x3e999999` (about 0.3) and the 500th gives `0x419feaa2` (about 19.98957). This verifies the accumulation order without running the FFT, logarithm implementation, or device.

## Byte evidence

The half-open file ranges below add **56 data bytes** and exclude the adjacent result-handling state. The numeric helper `0x0c093e3c` is grounded by the two direct calls above; the wider callback is not required as a new walk seed for this report.

| Unpacked range | Confirmed use |
|---|---|
| `[0x07a538,0x07a550)` | Frame-buffer cell, upper normalization word, Hann pointer, FFT work-context cell, counter and two-history pointer cell. |
| `[0x07a564,0x07a574)` | Level scratch cell, two raw-lane cells and reordered-transform cell. |
| `[0x07aac4,0x07aac8)` | Installed odd analysis callback pointer. |
| `[0x07bed4,0x07bedc)` | Two binary32 history coefficients. |
| `[0x19d81c,0x19d820)` | Odd pointer `0x002b9b35` loaded by the ECD logarithm veneer at `0x0c1b5812`. |

```sh
python3 analysis/verify_xip_ear_scan_spectrum.py unpacked.bin
```
