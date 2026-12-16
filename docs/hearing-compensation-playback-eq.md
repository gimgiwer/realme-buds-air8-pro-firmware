# Hearing compensation: from five gains to playback EQ

English | [Русский](hearing-compensation-playback-eq.ru.md) · [Hearing-test and compensation inputs](hearing-and-ear-scan.md) · [Playback EQ installation](eq-installation.md)

Static evidence for stock firmware **1.1.0.90**. Spans are half-open offsets in the unpacked image. Main XIP instructions and flash data use the `0x0c018000` and `0x2c018000` views, respectively. This describes a conditional local playback EQ path, not a measured frequency response, physical channel assignment, or a claim that any listener received compensation.

See also: [Hearing compensation shelf coefficients](hearing-compensation-shelf-coefficients.md).

## Flash template and selected live gains

After the two calls to HC 2.6.5 at `0x0c08ad02` and `0x0c08ad0c`, the caller copies **80 bytes** from the flash template at `0x2c1d8520` to the live records at `0x200c83a4`. For each of five rows, it reads the side selector using `0x0c07f78c`: zero chooses the first computed gain group and nonzero chooses the second. It writes one binary32 gain at row **+0x04**, leaving type, frequency and Q alone. The code at `0x0c08ad28..0x0c08ad34` advances the row by **16 bytes** while advancing the gain pointer by one float. The side selector comes from `0x200d21d6`; this alone does not label the physical left and right earbuds.

| Row file offset | Type byte | Initial gain | Center or cutoff | Q (shown rounded) |
|---|---:|---:|---:|---:|
| `0x1c0520` | 0 | 0 | 600 Hz | 0.707 |
| `0x1c0530` | 1 | 0 | 1,200 Hz | 1.2 |
| `0x1c0540` | 1 | 0 | 2,400 Hz | 1.2 |
| `0x1c0550` | 1 | 0 | 4,800 Hz | 1.2 |
| `0x1c0560` | 2 | 0 | 8,000 Hz | 0.707 |

The update sets local byte `0x200d5f31` to 1 through `0x0c092fcc` before rebuilding the rows. A separate path at `0x0c08ad38..0x0c08ad46` also sets that byte and restores the original template **without inserting computed gains**. Therefore the enable byte alone does not imply a nonzero gain.

## From live rows to the primary EQ parameters

After writing the gains, call `0x0c08ae54` requests a local playback-EQ refresh. The wrapper at `0x0c081370` submits event **0x26**; the registration at `0x0c0814ea..0x0c0814ee` points it at handler `0x0c07ffe4`. That handler calls `0x0c08477c`, which conditionally reaches the playback EQ setter through `0x0c08479a` → `0x0c1a8450` → `0x0c1a83e4`. This is a refresh request, not an unconditional PCM update. The setter also has an alternate route that does not rebuild the parameter pair here.

On the ordinary build path, `0x0c1a8422` builds a primary and secondary parameter block. The call at `0x0c1a835a` reaches the helper `0x0c07f060`. When the local flag getter `0x0c092fc0` is nonzero, this helper reads the same live pointer `0x200c83a4` at `0x0c07f0d4`. It copies **five** rows into temporary **13-byte** records, packing the type byte and the binary32 fields gain, frequency and Q with no padding. These follow a separate set of up to six rows in the merge, not a change to the stock preset pointer tables. For the finite values here the ordinary path takes the five type/frequency entries and carries through their gains; it does not replace them with a second lookup. The generated records are appended to the **primary** parameter block at `0x0c1a83b6` when the combined count permits it. The secondary parameter block does not get this append.

The combined primary parameters can then reach the hardware coefficient compiler at `0x0c1a390c`, along this setter's generated-parameter route through `0x0c1a8414` and `0x0c1a39c0`. The two compiled lane blocks go through the ordinary **conditional** submit at `0x0c1a3936`, not a separate software PCM multiplier. The [installer and its holdoff behavior](eq-installation.md#when-the-installer-takes-the-update) are shared with normal playback EQ. Static linkage does not prove that the installer accepted a specific request, the coefficients applied to a physical channel, or that a filter was audible.

## Type 1: the gain enters the peaking-filter design

Below the half-design-rate branch, the compiler at `0x0c0adbae..0x0c0adbbe` reads Q, divides the row frequency by the design rate **F**, loads the row gain **g**, and dispatches by type. Type 1 reaches `0x0c0ad668` through `0x0c0ad8f2`. The routine computes the power of 10 with exponent **g/20**, takes its square root, and evaluates sine and cosine of the normalized angle. The following is the ideal arithmetic corresponding to the binary32 operations and stores. The code uses fused operations in parts of this calculation, so the sketch is not a bit-exact host implementation.

```text
w = 2*pi*f/F
A = sqrt(10^(g/20))
alpha = sin(w)/(2*Q)
d = 1 + alpha/A
a1 = b1 = -2*cos(w)/d
a2 = (1 - alpha/A)/d
b0 = (1 + alpha*A)/d
b2 = (1 - alpha*A)/d
design_words = [1, a1, a2, b0, b1, b2]
```

These are intermediate design words, not hardware register order. For this single section with **g=0**, numerator and denominator match, giving ideal unity. With a synthetic **g=+6 dB**, **f=2,400 Hz**, **Q=1.2** and **F=46,875 Hz**, the magnitude at the center is **A² ≈ 1.9953**. The design rate is the compiler's input for this example, not a measured sample rate; the example is neither a complete cascade nor a response measured from earbuds.

## Code and data spans

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| `[0x0671f0, 0x0671f4)` | 4 | Live compensation records pointer used by the playback EQ builder. |
| `[0x067794, 0x067798)` | 4 | Side selector pointer from its getter. |
| `[0x0695a4, 0x0695a8)` | 4 | Registered odd Thumb callback for the EQ refresh. |
| `[0x072eb8, 0x072ec0)` | 8 | Template source and live destination pointers. |
| `[0x07afc8, 0x07afcc)` | 4 | Local enable pointer read by the getter. |
| `[0x07afd4, 0x07afd8)` | 4 | Same local enable pointer loaded by the setter. |
| `[0x095720, 0x095724)` | 4 | Binary32 approximation of 2π in type-1 design. |
| `[0x19dedc, 0x19dee0)` | 4 | Odd Thumb pointer loaded by the power-function veneer. |
| `[0x1c0520, 0x1c0570)` | 80 | Five complete 16-byte flash template records. |

The checker verifies **116 new typed bytes**, the nominal control and operand links, and synthetic single-filter arithmetic without executing firmware.

```sh
python3 analysis/verify_hearing_compensation_playback_eq.py unpacked.bin
```
