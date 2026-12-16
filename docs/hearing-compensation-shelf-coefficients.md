# Hearing compensation: low/high shelves and stored coefficients

English | [Русский](hearing-compensation-shelf-coefficients.ru.md) · [Hearing compensation in playback EQ](hearing-compensation-playback-eq.md) · [Coefficient records](eq-coefficients.md)

Static evidence for stock firmware **1.1.0.90**. Spans are half-open offsets in the unpacked image. Main XIP instruction addresses use base `0x0c018000`. The formulas and examples describe a single ordinary section for finite inputs, positive Q and a center strictly below half the design rate. They are not measurements of earbuds or evidence that compensation was active.

## What types 0 and 2 do

The five-row hearing-compensation flash template contains type **0** at **600 Hz**, three type **1** rows and type **2** at **8,000 Hz**. This report follows the shelf branches selected by the ordinary playback EQ compiler, not the table that chooses measured-result indices. The compiler calls the section designer at `0x0c0adbbe`; its type selector `0x0c0ad830` reaches type 0 at `0x0c0ad8cc` → `0x0c0ad36c`, and type 2 at `0x0c0ad900` → `0x0c0ad4e4`.

Each branch takes gain **g**, normalized frequency **f/F**, and **Q**. Like [type 1](hearing-compensation-playback-eq.md#type-1-the-gain-enters-the-peaking-filter-design), both branches compute **A = sqrt(10^(g/20))**. In the shelves, Q divides the half-sine term and the sine term is additionally multiplied by **2 sqrt(A)**. The arrangement of the cosine terms differs between branches. This yields a **low shelf** for type 0 and a **high shelf** for type 2:

```text
w = 2*pi*f/F
A = sqrt(10^(g/20))
P = A + 1
M = A - 1
c = cos(w)
t = 2*sqrt(A) * sin(w)/(2*Q)

low_a  = [P + M*c + t, -2*(M + P*c), P + M*c - t]
low_b  = A * [P - M*c + t,  2*(M - P*c), P - M*c - t]

high_a = [P - M*c + t,  2*(M - P*c), P - M*c - t]
high_b = A * [P + M*c + t, -2*(M + P*c), P + M*c - t]

a0, a1, a2 = a / a[0]
b0, b1, b2 = b / a[0]
design_words = [a0, a1, a2, b0, b1, b2]
```

The normalization and six stores follow `0x0c0ad428..0x0c0ad458` for type 0 and `0x0c0ad5a2..0x0c0ad5d2` for type 2. The sketch expresses the analytic result before binary32 roundoff and fused-operation ordering. It does not interpret Q as a consumer-facing shelf-slope control.

For the ideal transfer of one section, the shelf endpoints and center differ structurally from type 1, the peaking section. Here **center** means **f** in the design; **Nyquist** means half of the design rate **F**. At DC the unnormalized numerator and denominator each reduce to a sum of three terms; at Nyquist the middle term is subtracted. These substitutions cancel the sine terms and expose the reciprocal low/high endpoint orientations. At the center, shifting numerator and denominator by one phase factor gives real parts of opposite sign after removing the numerator factor A, and equal imaginary parts, so the magnitude is A.

| Ordinary section | DC | Center | Nyquist |
|---|---:|---:|---:|
| Type 0 low shelf | A² | A | 1 |
| Type 1 peak | 1 | A² | 1 |
| Type 2 high shelf | 1 | A | A² |

With synthetic **+6 dB**, **F=46,875 Hz**, **Q=0.707** and the individual stored shelf frequencies, the ideal ratios are **(1.9953, 1.4125, 1)** for the low shelf, and **(1, 1.4125, 1.9953)** for the high shelf. At **g=0** the two sides of each transfer match, as with type 1. Thus the template's **zero gains** are ideally neutral as compensation sections; this does not imply the complete playback EQ cascade is flat. Relative orientations, not absolute sound levels, follow from these calculations.

## From the design words to the installed representation

The ordinary non-first coefficient row takes its design words without the global gain multiplication used on the first row at `0x0c0ada94..0x0c0adac6`. The HC append at `0x0c1a83b6` follows the pre-existing nonempty preset in the ordinary compiled preset path, so none of those five appended compensation rows is the first row in that path. This does not describe every configuration or imply that earlier sections do not affect the signal.

For a nominal representable coefficient **x**, the conversion is **T(x) = trunc(x × 2²⁷)**. The three helpers reached through `0x0c1b5690`, `0x0c1b57c0` and `0x0c1b60a0` widen binary32 to binary64, multiply it by the binary64 constant **2²⁷**, then truncate to a signed integer. The low word of the scale is supplied as zero; the high word **0x41a00000** is loaded at `0x0c0ada54`. The final conversion at `0x002bc000` drops fractional magnitude before reapplying a negative sign at `0x002bc026..0x002bc02c`. For example, exact synthetic coefficients **±(3 × 2⁻²⁸)** give **±1.5** before truncation and stored integers **±1**, not a round-to-nearest result.

The six design words are reordered in each **24-byte** compiled slot. Before the writer's reorder, the slot contains **[T(b0), T(b1), T(b2), T(1), T(a1), T(a2)]**. The previously documented writer at `0x0c0b25c8` takes these as **[−T(a1), −T(a2), T(b1), T(b2), T(b0)]** in increasing destination order and does not copy **T(1)**. The sign reversal is a property of the writer, not a second coefficient fit. This report does not identify a live bank selection or give instructions for changing hardware state.

## Code and data spans

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| `[0x0954e0, 0x0954e4)` | 4 | Binary32 2π word loaded by type 0. |
| `[0x095664, 0x095668)` | 4 | Separate binary32 2π word loaded by type 2. |
| `[0x095c40, 0x095c4c)` | 12 | Compiler output pointer, binary32 zero and upper binary64 scale word. |
| `[0x19d69c, 0x19d6a0)` | 4 | Thumb target of binary32-to-binary64 conversion. |
| `[0x19d7cc, 0x19d7d0)` | 4 | Thumb target of binary64 multiplication. |
| `[0x19e0ac, 0x19e0b0)` | 4 | Thumb target of conversion toward zero to signed integer. |

The compiler pool prefix follows a separately verified terminal call at `0x0c0adc3a` into the known non-returning helper. The alignment halfword and the two following diagnostic pointers are not included. Other records and the shared power veneer were already mapped. The checker verifies **32 new bytes** and the nominal coefficient arithmetic without executing firmware.

```sh
python3 analysis/verify_hearing_compensation_shelf_coefficients.py unpacked.bin
```
