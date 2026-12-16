# CP8: three-way merges at lengths 120 and 480

English | [Русский](cp8-three-way-merges.ru.md) · [240-pair version](cp8-radix3-combination.md) · [Next merge](cp8-radix2-combination.md)

Stock 1.1.0.90 uses two more versions of the three-way merge. Although they compute rotation indices differently, the 120- and 480-pair branches use the same local integer coefficients at every position. Each invocation replaces three groups of five complex pairs with one group of 15, using the same rounding and signs as the 240-pair version.

## Two index calculations

The counter comparisons at `0x00202b70` and `0x00203664` both require three five-pair groups. The first work cursor starts at the incoming buffer minus 72 bytes and advances 40 bytes per additional gather. On the third gather it is eight bytes beyond the buffer start. Relative byte offsets −8, +32 and +72 reach positions k, k+5 and k+10. The loop advances the cursor by eight and uses offsets −16, +24 and +64 for its final stores. The three pairs thus remain in the same slots. Length 120 has eight such groups, length 480 has 32.

| Length | Setup and loop | Rotation indices at k = 0…4 | Additional imaginary scalar |
| ---: | --- | --- | --- |
| 120 | `0x00202b80..0x00202de0` | (0,0), (8,16), (16,32), (24,48), (32,64) | T+ `0x144` = imaginary part of pair 40 |
| 480 | `0x00203674..0x002038ba` | (0,0), (32,64), (64,128), (96,192), (128,256) | T+ `0x504` = imaginary part of pair 160 |

T denotes the rotation table from state +`0x108`. In the first branch a pointer P starts at T+64. The first rotation is read at P−64 and the second at 2P−T−128. P advances by 64 and stops at T+384. In the second branch a counter starts at zero, advances by 64 and stops at 320. The first rotation uses the counter shifted left by two, the second by three. Dividing the byte offsets by eight gives the indices in the table. In both branches the extra scalar is −1859775330 for the [reconstructed table](cp8-r240-twiddle-replay.md) with sign flag zero.

## Signed products from unsigned halves

The first six signed multiply-accumulates in each loop use the one-third word `0x2aaaaaaa` and bias 2³⁰. The two rotations then use unsigned wide products with corrections to the **high** words. For words x and y, let X and Y be their unsigned bit patterns. The high word is the upper half of X×Y plus X times the sign mask of y plus Y times the sign mask of x, modulo 2³². A mask is 0 for nonnegative inputs and −1 for negative inputs. The low word needs no adjustment. This is visible in the sign-mask products at `0x00202c60..0x00202ce0` and `0x0020374a..0x002037bc`, followed by the wide products and carry or borrow propagation. Each combined real or imaginary component receives **one** rounding bias.

```text
q(z) = wrap32((z + 2^30) ASR 31)
third(x) = q(x * 0x2aaaaaaa)
a = third(X[k])
u = cmul_round(third(X[k+5]),  T[k * R/15])
v = cmul_round(third(X[k+10]), T[k * R/15 * 2])
s = u+v; d = u-v
m = a - ASR1(s)
p = q(d * T[R/3].im)
Y[k]    = a+s
Y[k+5]  = (m.re-p.im, m.im+p.re)
Y[k+10] = (m.re+p.im, m.im-p.re)
```

All scalar operations on pairs act component by component except the explicit complex products. At k = 3, synthetic inputs (51, −21), (110, −77), (−128, 117) give u = (−13, −43) and v = (58, −6). The imaginary sum is −49. Its arithmetic half is −25, not −24. The outputs are (62, −56), (−37, 79), (27, −43). Replacing the shift by truncation toward zero changes the last two imaginary parts to 78 and −44.

Run `python3 -B analysis/verify_cp8_three_way_merges.py unpacked.bin`. The [checker](../analysis/verify_cp8_three_way_merges.py) checks the two instruction sequences, literal reads, addresses and signed products, then compares this reconstruction with the previously traced three-way formula. This is a local host check, not execution of the firmware or a negotiated codec observation.
