# Main RAM2: binary32 logarithm and exponential for PCM gains

English | [Русский](ram2-pcm-log-exp.ru.md) · [Local PCM gain curves](xip-pcm-gain-curves.md) · [CP0 spectral shaping caller](cp0-complex-audio-gain.md)

Static evidence for stock firmware **1.1.0.90**. RAM2 file **0x00b5a8** corresponds to the instruction view **0x002b9b20** and the load view **0x200b9b20**. File ranges are half-open in the unpacked image. This report follows positive normal binary32 logarithm inputs and ordinary moderate exponential inputs with a normal output. It does not characterize exceptional values, attribute a library build or measure a playback curve.

## Two different helpers behind one gain curve

Mode **1** of the [PCM gain updater](xip-pcm-gain-curves.md#conditions-and-arithmetic) floors its two input gains at the stored binary32 value **0x358637bd** before taking logs at **0x0c0e0a66** and **0x0c0e0a76**. It subtracts the logarithms and interpolates with one fused multiply-add at **0x0c0e0a92**. The resulting argument goes to the exponential at **0x0c0e0a9a**. The separate dynamic-EQ initialization also calls that exponential at **0x0c0de3ee** and **0x0c0de402**.

| Operation | XIP veneer | RAM2 wrapper → core |
|---|---|---|
| Natural logarithm | **0x0c1b6150** | **0x002ba83c** → **0x002b9c60**, call at **0x002ba846** |
| Natural exponential | **0x0c1b5880** | **0x002b9e60** → **0x002b9edc**, call at **0x002b9e6a** |

The target words at **0x19e15c** and **0x19d88c** were already mapped. This reconstruction treats the cores independently. It is not a single call to a power function.

## Logarithm: bit-level reduction and two correction forms

For a positive normal input, let **u** be the 23 fraction bits and **e** the stored exponent minus 127. The core at **0x002b9c80..0x002b9cae** forms a carry from **u + 0x004afb20**. Without carry, the reduced number **m** retains u with exponent field 127. With carry, it retains u with exponent field 126 and increases the integer exponent **k** by one. In either case **x = 2ᵏm**, and **f = m−1**. The split natural-log constants are **0x3f317180** and **0x3717f7d1**, approximately **0.693138123** and **0.00000905800061**.

When **(u+15) & 0x007ffff0** is zero, the code uses the short path. An exact reduced **f=0** returns zero for k=0, or combines **k·ln2_hi** and **k·ln2_lo** otherwise. For nonzero f on the short path, the correction is **f²(½−f/3)** using the stored binary32 one-third. The ordinary polynomial branch sets **s=f/(2+f)**, **z=s²**, and groups the seven coefficients by odd/even indices:

```text
w = z*z
odd  = L1 + w*(L3 + w*(L5 + w*L7))
even = L2 + w*(L4 + w*L6)
R = z*odd + w*even

when 0x30a3d0 <= u <= 0x35c288:
    h = (0.5*f)*f
    log(m) ≈ f - (h - s*(h + R))
otherwise:
    log(m) ≈ f - s*(f - R)
```

The signed fraction-bit test for the two correction forms is at **0x002b9d2e..0x002b9d38**, with the branch at **0x002b9d5e**. The grouped evaluation at **0x002b9d3a..0x002b9d5a** uses separately rounded squares and fused multiply-adds. When k is nonzero, the low log term is combined with the selected correction before the high term is fused into the result (**0x002b9dc0..0x002b9e18**). The formulas above show algebraic structure, not an instruction to sum all terms in arbitrary order.

## Exponential: sign pairs, polynomial and exponent adjustment

The exponential core uses absolute-value comparisons against the stored binary32 words **0x3eb17218** and **0x3f851591**, about **0.346573591** and **1.03972065**. At or below the first threshold the input needs no range reduction; the very small branch for **|x| < 2⁻²⁸** returns **1+x**. Above the first threshold and at or below the second, it sets **k=+1** or **−1** according to the sign. Higher magnitudes in the stated ordinary range use **k = trunc(fmaf(x, inv_ln2, bias[sign]))**, where the two bias values are **+0.5, −0.5**. The sign-indexed table at **0x200c661c** contains those biases followed by the positive/negative pairs for **ln2_hi** and **ln2_lo**. These reads are independent of the nearby trigonometric tables.

The worker forms **hi ≈ x−k·ln2_hi**, **lo ≈ k·ln2_lo**, and **r=hi−lo**. The k=±1 branch explicitly loads the two signed table entries before subtracting; the larger-argument branch uses the fused high-term subtraction at **0x002ba066**. With **z=r²**, the stored five coefficients form **c = r−z·(P1+z·(P2+z·(P3+z·(P4+z·P5))))**. The unscaled path then returns the algebraic form **1−(r·c/(c−2)−r)**. The reduced path uses **1−((lo−r·c/(2−c))−hi)** and adds **k << 23** to the binary32 word for a normal result. The order of that reconstruction is visible at **0x002b9f72..0x002b9f9c**; it is not a second multiplication by a computed power.

## Numerical examples

Using binary32-rounded operations in a host-side arithmetic reconstruction, **ln(2)** yields **0x3f317218**, and **ln(1.40625)** takes the half-square correction and yields **0x3eae8dee**. The exponential reconstruction gives **0x3ebc5ab2** for **−1** and **0x40ec7326** for **2**, covering the signed one-step and larger reduction branches. For a synthetic PCM gain transition from **0.25** to **1** at half the steps, the two log calls, the fused interpolation and the exp evaluation give **0.5** (**0x3f000000**), rather than the linear **0.625**. These are arithmetic checks, not firmware or device execution.

## Checked file spans

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| **[0x00b8a4, 0x00b8b0)** | 12 | Log mantissa carry and near-one masks, and zero on the exact branch. |
| **[0x00b8b8, 0x00b8e8)** | 48 | Seven log coefficients, the two integer branch edges, one-third and split ln(2). |
| **[0x00bb0c, 0x00bb34)** | 40 | Exp reduction thresholds, two signed-table pointers, five coefficients and the constant used by the tiny-input branch. |
| **[0x00bb38, 0x00bb48)** | 16 | Exp sign-bias table pointer, inverse ln(2) and the split terms. |
| **[0x0180a4, 0x0180bc)** | 24 | Six consumed floats: signed bias, high and low logarithm pairs. |

The checker covers **140 new data bytes** and the directly linked instructions. The two pure numerical cores add separate candidate entries; the surrounding wrapper-only paths and neighboring data are not classified by this report.

```sh
python3 analysis/verify_ram2_pcm_log_exp.py unpacked.bin
```
