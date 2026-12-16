# CP slot 6: the 110-pair branch's ten-point butterfly

English | [Русский](cp6-radix10-butterfly.ru.md) · [Mixed-radix layout](cp6-dsp-code.md#exact-gather-and-transpose) · [Separate 120-pair branch](cp6-r120-joined-transform.md)

The stock **1.1.0.90** CP6 synthesis path for length **220** uses a ten-point complex butterfly after its 11-point stage and transpose. Eleven calls at `0x0020482e..0x0020487e` enter `0x00202c08` on consecutive 80-byte groups. Each call reads and replaces ten complex binary32 pairs. This report reconstructs those ten local outputs, not the preceding 11-point arithmetic or the complete 110-pair transform.

See also: [LLAC eleven-pair arithmetic and accumulation order](cp6-radix11-butterfly.md).

## Pair grouping, centers and skews

The kernel pairs (0,5), (1,9), (2,8), (3,7) and (4,6). The sums and differences appear at `0x00202c54..0x00202ca0` and `0x00202cb4/0x00202cb8`. The two contributions to the skew are grouped differently for odd and even output families: one uses B[1]+B[4] with B[2]+B[3], the other B[1]−B[4] with B[2]−B[3]. Keeping only the subtraction would give correct results for some sparse inputs but not general mixed inputs.

The four stored constants K0–K3 are **`0x3f4f1bbd`**, **`0x3f737871`**, **`0x3f167918`** and **`0x3e9e377a`** in order. They are read at `0x00202ca4..0x00202cb0` from the [already mapped pool](cp6-dsp-code.md#literal-pools) `[0x02f414,0x02f424)`. In the formulas below ordinary operations round each component to binary32 before the next operation. FA(c,x,k) is c+x×k with one rounding; an FA with a negative coefficient represents the corresponding fused subtract. The products inside b32 are separately rounded.

```text
pairs = [(0,5),(1,9),(2,8),(3,7),(4,6)]
for j,(l,r) in enumerate(pairs):
    A[j] = x[l] + x[r]
    B[j] = x[l] - x[r]

P = A[1] + A[4];  Q = A[2] + A[3]
D = A[1] - A[4];  E = A[2] - A[3]
Uplus = B[1] + B[4];  Uminus = B[1] - B[4]
V = B[2] + B[3];  W = B[2] - B[3]

Y[0] = (A[0] + P) + Q
Y[5] = (B[0] - D) + E
C[1] = FA(FA(B[0],D, K0),E, K3)
C[2] = FA(FA(A[0],P, K3),Q,-K0)
C[3] = FA(FA(B[0],D,-K3),E,-K0)
C[4] = FA(FA(A[0],P,-K0),Q, K3)

S[1] = FA( b32(V*K1),Uplus, K2)
S[2] = FA( b32(W*K2),Uminus,K1)
S[3] = FA(-b32(V*K2),Uplus, K1)
S[4] = FA(-b32(W*K1),Uminus,K2)

for k in 1..4:
    Y[k]    = (C[k].re + S[k].im, C[k].im - S[k].re)
    Y[10-k] = (C[k].re - S[k].im, S[k].re + C[k].im)
```

Output 0 is an unscaled sum. Output 5 alternates the input signs, grouped as shown, and uses no trigonometric multiply. For the other eight, the same center and skew feed each pair of complementary slots. The store offsets are natural, even though the instructions are interleaved.

## Stores and host checks

| Output | Real and imaginary stores |
| --- | --- |
| 0 | `0x00202e14/0x00202ddc` |
| 1 | `0x00202dcc/0x00202e20` |
| 2 | `0x00202e24/0x00202e28` |
| 3 | `0x00202e38/0x00202e3c` |
| 4 | `0x00202e44/0x00202e4c` |
| 5 | `0x00202d90/0x00202dd8` |
| 6 | `0x00202e48/0x00202e50` |
| 7 | `0x00202e30/0x00202e40` |
| 8 | `0x00202e1c/0x00202e2c` |
| 9 | `0x00202e10/0x00202e18` |

For a host-only test with x[1] = (1,0) and all other words zero, Y[1] = (K0,−K2), Y[9] = (K0,+K2), and Y[5] = (−1,0). Those signs distinguish the forward and inverse conventions. As a separate rounding check, let x[0] = (−K0,0), x[1].re be binary32 `0x3f800001`, and all other words be zero. Y[1].re is **`0x33cf1bbd`**; rounding the first product before subtracting K0 would give **`0x34000000`**. For a mixed complex vector using all ten inputs, all 20 components match an independent unnormalized forward DFT within 0.000004 in this example. This is not a universal bound or a measurement.

The [checker](../analysis/verify_cp6_radix10_butterfly.py) pins the stock image and witnesses the exact instructions, destinations and calculations without executing firmware. No byte annotations or code roots are added.

```sh
python3 -B analysis/verify_cp6_radix10_butterfly.py unpacked.bin
```
