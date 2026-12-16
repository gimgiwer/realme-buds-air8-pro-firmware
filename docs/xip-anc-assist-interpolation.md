# XIP: ANC Assist interpolation groups and feedback history

English | [Русский](xip-anc-assist-interpolation.ru.md) · [Preceding local sample arithmetic](xip-pilot-quarter-wave.md) · [Shared-config pilot fields](xip-anc-assist-pilot-config.md)

Static evidence for stock firmware **1.1.0.90**. Code uses the XIP view at **0x0c018000**; file ranges are half-open in the unpacked image. This note considers values already present in the local arithmetic. It does not describe device operation, emit a signal, or identify a measured acoustic response.

## Complete groups and the single-word bypass

The ordinary wrapper calls **0x0c0e3c6c** at **0x0c0e3570**. At **0x0c0e3c72..0x0c0e3c88**, the worker computes group size **G = (R × 0x10624dd3) >> 41** by taking the upper 32 product bits and shifting them nine more places. R comes from the wrapper's stored rate word. For the ordinary groups here, this implements the integer quotient by 8,000. The output count **N** is divided by G to obtain the number of complete groups. For example, with synthetic N=24 and G=1, 2, 6 or 12, the respective group counts are **24, 12, 4 and 2**. The report assumes exact complete groups; it does not reconstruct other input handling.

Let **x** denote the already scaled binary32 value at **0x0c0e3dd8**. In the G=1 branch at **0x0c0e3f78** the worker writes x directly and does not advance the interpolation history. G=2 goes to **0x0c0e40b6**, G=6 to **0x0c0e411a**, and G=12 to the unrolled block starting at **0x0c0e3df8**. Each path writes G contiguous four-byte results per x. At the common loop end **0x0c0e3ee8..0x0c0e3eee**, the destination advances by **4×G**. The 12-element path delays some stores (for example word 2 is stored at **0x0c0e3eb0**), but the memory order follows the word offsets.

## Three coefficient sets and their phases

In this table, **b** is the edge numerator coefficient, **m** the middle coefficient, **c** the stored edge sum, and **a1/a2** are the values multiplied by earlier outputs and **subtracted**. These are binary32 words, not inferred symmetric coefficients. In all three rows c is the nearest binary32 sum of b and m. For G=2 and G=6, m is exactly 2b; for G=12, it is not. G=6 and G=12 share a1/a2 but read their own numerator terms.

| G | b | m | c | a1 | a2 |
|---:|---|---|---|---|---|
| 2 | **0x3cf56350** | **0x3d756350** | **0x3db80a7c** | **0xbfba24a7** | **0x3f12f5b9** |
| 6 | **0x3b8052da** | **0x3c0052da** | **0x3c407c47** | **0xbfe85d19** | **0x3f54bcc8** |
| 12 | **0x3b8052e1** | **0x3c0052d6** | **0x3c407c46** | **0xbfe85d19** | **0x3f54bcc8** |

Let **x1/x2** and **y1/y2** be the newest and penultimate input and output history words. The first result starts with the older input product, adds the newer input term, subtracts newest and older feedback in that order, then adds the current input. The second result uses the edge sum and subtracts feedback from the just-computed result. For G=2 the edge product is fused with the existing term. For G=6 or 12 it is first rounded on its own and then added. Those longer groups reuse one common feed-forward term for their remaining phases:

```text
Y0 = round(b*x2)
Y0 = fma(m, x1, Y0)
Y0 = fma(-a1, y1, Y0)
Y0 = fma(-a2, y2, Y0)
Y0 = fma(b, x, Y0)
q  = fma(b, x1, round(-a2*y1))
Y1 = fma(-a1, Y0, fma(c, x, q))                   if G == 2
Y1 = fma(-a1, Y0, round(round(c*x) + q))           if G == 6 or G == 12

H  = fma(b, x, round(c*x))
Yi = fma(-a1, Y[i-1], fma(-a2, Y[i-2], H))         for i = 2..G-1
```

Here **round** and **fma** round to binary32 once; the notation does not replace the longer paths with one floating-point expression. The first-result dependencies are visible at **0x0c0e3df8..0x0c0e3e44**, **0x0c0e40be..0x0c0e4102** and **0x0c0e411a..0x0c0e4172** for G=12, 2 and 6 respectively. Their later recurrence steps preserve the two feedback operands even though the register aliases and store order differ.

## Cold and retained state

Initialization clears the four history words at **0x0c0e3bf4**, **0x0c0e3bfa**, **0x0c0e3c00** and **0x0c0e3c02**. They are reloaded at **0x0c0e3cfc**, **0x0c0e3d04**, **0x0c0e3d0c** and **0x0c0e3d14**. The two input words live at **0x200dead0/0x200dead4**, and the two output words at **0x200dead8/0x200deadc**, newest first in each pair. A completed G=2, 6 or 12 group assigns **x1=x2=x**, **y1=Y[G−1]** and **y2=Y[G−2]**. The normal finish at **0x0c0e3f30..0x0c0e3f4a** saves those words only when the interpolation branch marked them changed. Thus a direct G=1 group can read the prior state on entry without changing it.

A host-side finite arithmetic example with **x=1** and four zero history words gives these first and last results. With the synthetic warm history **(−0.25, 0.375, 0.0625, −0.1875)**, x=**0.625** and G=6, the two saved output words instead become **0x3f670719** and **0x3f5233f9**, newest first. These checks are single arithmetic groups, not generated audio or observations of the earbuds.

| G | First result word with zero history | Last result word with zero history |
|---:|---|---|
| 1 | **0x3f800000** | **0x3f800000** |
| 2 | **0x3cf56350** | **0x3e08a091** |
| 6 | **0x3b8052da** | **0x3e3ac5b6** |
| 12 | **0x3b8052e1** | **0x3f07fc76** |

## Checked file spans

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| **[0x0cbf9c, 0x0cbfa0)** | 4 | Group-size multiply-high operand. |
| **[0x0cbfb4, 0x0cbfc4)** | 16 | Two G=12 numerator words and two feedback words shared by G=6 and G=12. |
| **[0x0cbfd8, 0x0cbfdc)** | 4 | Newest-input history pointer loaded and used again for the normal save. |
| **[0x0cbfe0, 0x0cbfec)** | 12 | Remaining input and output history pointers, excluding the intervening unrelated literal. |
| **[0x0cc000, 0x0cc004)** | 4 | Precombined G=12 edge word. |
| **[0x0cc008, 0x0cc028)** | 32 | Five G=2 coefficient words and three G=6 numerator words. |

The checker covers **72 new data bytes** and the ordinary code that reads them. This is a more detailed analysis of an already linked worker, not a new code root.

```sh
python3 analysis/verify_xip_anc_assist_interpolation.py unpacked.bin
```
