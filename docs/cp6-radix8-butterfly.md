# CP slot 6: the in-place eight-pair transform butterfly

English | [Русский](cp6-radix8-butterfly.ru.md) · [Mixed-radix layout](cp6-dsp-code.md#exact-gather-and-transpose) · [Synthesis overlap](cp6-post-transform-math.md)

Stock **1.1.0.90** CP6 uses a binary32 eight-point complex butterfly in the 240-sample synthesis branch. The kernel writes the eight pairs back in place. Its signs match a **forward**, unnormalized eight-point DFT, but its results follow separately rounded sums and fused final operations rather than exact DFT arithmetic. This is one local stage, not the complete 120-pair transform or measured playback.

See also: [LLAC 15-pair stage: outputs 0, 5 and 10](cp6-radix15-third-harmonics.md).

## Call, reads and stores

After the [15-by-8 gather](cp6-dsp-code.md#exact-gather-and-transpose), the fifteen calls from `0x002055ec` through `0x0020565c` enter `0x002032d8` on consecutive 64-byte groups. The kernel reads two binary32 words per pair from offsets 0 through `0x3c` before the first output store. Its last instruction is `bx lr` at `0x0020344c`. The output is stored at the natural eight pair offsets even though the float stores are interleaved. The subsequent transpose starts at `0x00205660`.

At `0x00203314..0x0020335c` the kernel combines pairs four positions apart. Let A[j] be the componentwise sum and B[j] the difference for j = 0–3. The next steps form even outputs from the A terms without coefficient multiplication. The odd outputs use two distinct stored binary32 words, G = `0x3f3504f3` and M = `0xbf3504f3`, from the [already documented literals](cp6-dsp-code.md#literal-pools) `[0x02fa0c,0x02fa14)`, loaded at `0x002033b4/0x002033c4`. G is the rounded positive 1/√2, and M is its exact opposite.

## Arithmetic and sign witnesses

The following operations round each scalar addition or subtraction separately to binary32. FMA evaluates c + x×g with one rounding; FMS evaluates c − x×g with one rounding. Interleaving the two components does not fuse any of the earlier additions. The code uses the negative coefficient M specifically for the imaginary word of the third and seventh outputs.

```text
for j in 0..3:
    A[j] = add32(x[j], x[j+4])
    B[j] = sub32(x[j], x[j+4])

T0 = add32(A[0], A[2])
T1 = sub32(A[0], A[2])
T2 = add32(A[1], A[3])
D.re = A[1].re - A[3].re
D.im = A[3].im - A[1].im
Y[0] = add32(T0, T2)
Y[4] = sub32(T0, T2)
Y[2] = (T1.re - D.im, T1.im - D.re)
Y[6] = (T1.re + D.im, T1.im + D.re)

C1 = (B[0].re + B[2].im, B[0].im - B[2].re)
C3 = (B[0].re - B[2].im, B[0].im + B[2].re)
u = B[1].re - B[3].re
v = B[1].im + B[3].im
p = B[1].re + B[3].re
q = B[1].im - B[3].im
S1 = (u + v, q - p)
S3 = (v - u, p + q)

Y[1] = (FMA(C1.re, S1.re, G), FMA(C1.im, S1.im, G))
Y[5] = (FMS(C1.re, S1.re, G), FMS(C1.im, S1.im, G))
Y[3] = (FMA(C3.re, S3.re, G), FMA(C3.im, S3.im, M))
Y[7] = (FMS(C3.re, S3.re, G), FMS(C3.im, S3.im, M))
```

Here `add32` and `sub32` mean **floating-point** pair operations, not low-word wrap. The C1 components are made at `0x00203394/0x0020338c`, and the C3 components at `0x0020339c/0x00203374`. S1 takes its two words at `0x002033a0/0x002033c0`; S3 at `0x00203378/0x002033c8`. The fused results go to these exact pairs:

| Odd output | Fused real / imaginary instruction | Pair offset |
| --- | --- | ---: |
| 1 | `0x00203408/0x00203404` | `0x08` |
| 3 | `0x002033d0/0x002033ec` | `0x18` |
| 5 | `0x0020340c/0x00203410` | `0x28` |
| 7 | `0x002033d8/0x002033f4` | `0x38` |

For a host-only test with x[1] = (1,0) and all other pairs zero, Y[2] = (0,−1) and Y[6] = (0,+1): the signs distinguish the forward and inverse conventions. As a separate rounding test, use x[0] = (−G,0), x[1] = (the binary32 word `0x3f800001`,0), and all other pairs zero. The real output Y[1] is **`0x33b504f3`** with the fused update; rounding the product before subtracting G yields **`0x33800000`** instead. The [checker](../analysis/verify_cp6_radix8_butterfly.py) also compares all 16 components of a mixed host vector to an independently evaluated eight-point DFT. Neither test runs the kernel on firmware or verifies the following 15-point stage.

No new byte annotations or code roots are needed. Reproduce on the pinned stock image with Capstone 5:

```sh
python3 -B analysis/verify_cp6_radix8_butterfly.py unpacked.bin
```
