# CP0 FFT: First Radix-4 Stage and Its Two Weight Streams

English | [Русский](cp0-fft-first-radix4-stage.ru.md) · [Pair permutation](cp0-fft-pair-permutation.md) · [Real-bin folding](cp0-real-fft-mirror-fold.md) · [FFT constructor](cp0-audio-transform.md)

Stock **1.1.0.90**. Both real FFT directions call the same first complex stage at `0x002033bc`, via `0x00203eea` or `0x002040be`. The stage overwrites adjacent blocks of eight complex pairs; its first block has a special arithmetic schedule. This reconstructs the complete ordinary first stage, not the later complex stages or a measured FFT result.

See also: [CP0 FFT: strided stages and fused rotations](cp0-fft-strided-radix4-stage.md).

## Block geometry and common butterfly

The arguments are N in raw 32-bit words, the scratch pointer, and the base of the **first** generated coefficient row, which has already undergone [whole-pair bit reversal](cp0-fft-pair-permutation.md). The second row is used in the separate real-bin fold, not here. Each 16-word block contains two adjacent four-pair butterflies. In the first block, both are spelled out at `0x002033bc..0x002034e2`. For later blocks, the loop at `0x002034f8..0x002036a4` advances the scratch pointer by 64 bytes. There are exactly **16** such blocks for N=256 and **32** for N=512, including the first one.

In this pseudocode, ordinary operations round individually to binary32 (**b32**), including componentwise sums and differences. **fma32** rounds the fused value just once. The leading product in each rotated output is already rounded before the FMA.

```text
B4(a, b, c, d):
    S = a + b; T = c + d
    D = a - b; E = c - d
    Y0 = S + T
    Y1 = (D.re - E.im, D.im + E.re)
    Y2 = S - T
    Y3 = (D.re + E.im, D.im - E.re)
    return (Y0, Y1, Y2, Y3)

rot(z, c, s):
    return (fma32(c, z.re, -b32(s*z.im)),
            fma32(c, z.im,  b32(s*z.re)))

rot3(c, s, t):
    return (fma32(-t, s, c), fma32(t, c, -s))
```

## Block zero: one plain half and one special half

The lower half writes all four outputs of B4 without a weight. The upper half starts with the same sums and differences, but writes the following in output order. Here h=w[2], and S/T/D/E denote the intermediate pairs shown in B4.

| Upper output | Direct expression |
| ---: | --- |
| 0 | S+T |
| 1 | (b32((Y1.re−Y1.im)×h), b32((Y1.re+Y1.im)×h)), with the sum and difference rounded before scaling |
| 2 | (T.im−S.im, S.re−T.re), a quarter-turn without a multiply |
| 3 | (b32((v−u)×h), b32((u+v)×h)), where u=D.re+E.im and v=E.re−D.im |

The h load is at `0x00203490`; its four products are at `0x002034b4..0x002034c0`. The reverse subtraction in output 2 and the reverse difference v above reflect the actual instruction order; this is not a call to a generic complex multiply for each output.

## All later blocks: two cursors, direct and derived rotations

For block j starting at 1, set **a,b = w[2j],w[2j+1]** and **c,s,d,e = w[4j],w[4j+1],w[4j+2],w[4j+3]**. The first cursor advances eight bytes and the second sixteen per block. The ordinary last block reads through w[63] or w[127] for N=256 or 512. The lower half forms **rot3(c,s,b32(2b))** and the upper forms **rot3(d,e,b32(2a))**. Each pair is formed from two fused operations, not a read of two extra coefficient words.

| Output of B4 | Lower half | Upper half |
| ---: | --- | --- |
| 0 | Y0 | Y0 |
| 1 | rot(Y1,c,s) | rot(Y1,d,e) |
| 2 | rot(Y2,a,b) | (fma32(−b,Y2.re,−b32(a×Y2.im)), fma32(−b,Y2.im,b32(a×Y2.re))) |
| 3 | rot(Y3,lower derived pair) | rot(Y3,upper derived pair) |

The two lower derived terms are at `0x0020352c` and `0x00203558`; the two upper ones at `0x0020360a` and `0x0020363c`. Note the upper output 2 subtracts a product from the separately rounded leading term in both components (`0x00203660..0x00203664`). The two halves write to separate consecutive four-pair destinations within the same scratch block.

## Offline controls

For exact reproducibility, the verifier uses these synthetic inputs, rounded to binary32. They do not purport to be samples or coefficients observed on a device.

```text
x[k].re = b32(((73*k + 5*N) % 97 - 48) / 23)
x[k].im = b32(((37*k + 11) % 79 - 39) / 17)
w[i]    = b32(((17*i) % 47 + 9) / 64)
```

| N | SHA-256 of little-endian first-stage result words | Differences if all modeled FMAs are split |
| ---: | --- | ---: |
| 256 | `bca5ce00b34cd935c47641646740894764796bb1d32a8fa5541b4c130d53bb51` | 41 of 256 words |
| 512 | `994568138cac24e1cb597dddca083bbea3daf71f817f0c34d795e1c6a2b19f04` | 99 of 512 words |

In the N=256 fixture, scratch word 21 is **`0x3ec5d4c8`** with the fused schedule, versus **`0x3ec5d4c7`** when the multiply and add are split. These are host computations, not a run of the stock image. The routine's **754 bytes** at `[0x0204e4,0x0207d6)` were already instruction candidates. No new data annotations or entry points.

Run the [read-only static verifier](../analysis/verify_cp0_fft_first_radix4_stage.py):

```sh
python3 analysis/verify_cp0_fft_first_radix4_stage.py unpacked.bin
```
