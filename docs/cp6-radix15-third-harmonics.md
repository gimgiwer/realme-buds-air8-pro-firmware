# CP slot 6: radix-15 outputs at indices 0, 5 and 10

English | [Русский](cp6-radix15-third-harmonics.ru.md) · [First-stage radix-8 arithmetic](cp6-radix8-butterfly.md) · [Mixed-radix layout](cp6-dsp-code.md#exact-gather-and-transpose)

In stock **1.1.0.90** CP6, the second stage of the 240-sample synthesis transform uses an in-place 15-pair butterfly. Three of its local outputs, at indices **0, 5 and 10**, use pair sums from the three residue classes modulo 3. This account reconstructs those three outputs, with their actual binary32 operation order. It does not characterize the other twelve outputs or the final synthesis samples.

See also: [LLAC 15-pair stage: outputs 3, 6, 9 and 12](cp6-radix15-fifth-harmonics.md).

## Groups and the exact sum order

After the first eight-pair stage and the transpose, eight calls at `0x00205d62..0x00205d9a` enter `0x00203458` on consecutive 120-byte groups. Each group consists of 15 complex binary32 pairs. The code at `0x002034cc..0x00203538` adds or subtracts selected pairs before working on the outputs. A0 and B0 belong to residue class 1, A1 and B1 to class 2. The code adds across the classes **before** the next reduction. Treating the whole computation as three independently accumulated sums would give the same symbolic DFT but can round differently.

Use `b32` for one binary32 rounding, and let every ordinary sum and difference between pairs below round each component separately. The differences E0 and E1 subtract the residue-2 input from the residue-1 input. The final central difference, however, subtracts x[5]−x[10]; x[5] is residue 2 and x[10] is residue 1. This preserves the sign order actually used by the kernel.

```text
A0 = x[1] + x[4];   A1 = x[2] + x[8]
B0 = x[7] + x[13];  B1 = x[11] + x[14]
Z = (x[3] + x[12]) + (x[6] + x[9])
P = (x[5] + x[10]) + ((A0 + A1) + (B0 + B1))
E0 = A0 - A1
E1 = B0 - B1
D = (E0 + E1) - (x[5] - x[10])

Y[0] = (P + x[0]) + Z
C.re = FMA(Y[0].re, P.re, -1.5)
C.im = FMA(Y[0].im, P.im, -1.5)

Y[5].re  = FMS(C.re, D.im, M)
Y[5].im  = FMS(C.im, D.re, G)
Y[10].re = FMA(C.re, D.im, M)
Y[10].im = FMA(C.im, D.re, G)
```

Here FMA(c,x,g) rounds c+x×g once, and FMS(c,x,g) rounds c−x×g once. M = `0xbf5db3d7` and G = `0x3f5db3d7` are the stored negative and positive binary32 approximations of √3/2, loaded at `0x002036ca/0x002036de` from the [already mapped pool](cp6-dsp-code.md#literal-pools) at `[0x02ff48,0x02ff50)`. No scale is applied to Y[0]. Its two components are saved before the worker reuses those registers for other bins.

## Evidence at the three output slots

| Local output | Arithmetic witnesses | Real and imaginary stores |
| --- | --- | --- |
| 0 | Separate additions at `0x0020361e/0x00203632/0x00203686/0x0020368a` | `0x0020387a/0x0020387e` |
| 5 | Center at `0x002036b2/0x002036b6`; FMS at `0x002036d6/0x002036e6` | `0x00203722/0x002036ee` |
| 10 | Same center; FMA at `0x002036da/0x0020372e` | `0x00203786/0x00203912` |

For a host-only sign test, take x[1] = (1,0) and all other inputs zero. The three pairs are **(1,0), (−0.5,−G), (−0.5,+G)**. The two imaginary signs match the forward DFT. In a separate cancellation test, take x[0] = (0.5,0), x[1] = (the binary32 word `0x3f800001`,0) and all other pairs zero. The real center, also the real output Y[5] in this example, has word **`0xb3800000`**. Rounding P×(−1.5) before adding Y[0] would produce **`0xb4000000`** instead. The [checker](../analysis/verify_cp6_radix15_third_harmonics.py) also compares the three reconstructed pairs against a direct forward DFT for a mixed complex vector using all 15 inputs.

No new byte annotations or code roots are needed. Reproduce the static checks and host arithmetic on the pinned stock image; no firmware is executed.

```sh
python3 -B analysis/verify_cp6_radix15_third_harmonics.py unpacked.bin
```
