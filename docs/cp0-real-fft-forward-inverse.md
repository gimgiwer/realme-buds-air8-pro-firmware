# CP0 Real FFT: Final Butterflies and Forward/Inverse Closure

English | [Русский](cp0-real-fft-forward-inverse.ru.md) · [Constructor and packed adapters](cp0-audio-transform.md) · [Pair permutation](cp0-fft-pair-permutation.md) · [First complex stage](cp0-fft-first-radix4-stage.md) · [Strided stages](cp0-fft-strided-radix4-stage.md) · [Real-bin fold](cp0-real-fft-mirror-fold.md)

Stock **1.1.0.90**. In the linked real FFT, effective **N=256** ends its complex work with a radix-2 butterfly and **N=512** ends with a radix-4 butterfly. This identifies the last distinct arithmetic stage for both forward and inverse transforms and joins it with the previously traced stages. The finite end-to-end check uses **host-rounded ideal trigonometry** to build the coefficient rows. It is not a bit-exact replay of the firmware's trig helpers or a device measurement.

See also: [CP0 FFT: coefficients from the firmware arithmetic](cp0-fft-stock-coefficient-generation.md).

## The last width is 128 words, in both cases

The two intermediate positive-stride calls use l=8 then l=32. Their progression next yields stage width **128 words**. The forward comparisons at `0x00203f0a..0x00203f12` choose the radix-4 path at `0x00203fe8` when N=512 and otherwise the radix-2 path at `0x00203c6a` for N=256. The inverse comparisons at `0x002040d8..0x002040e0` select `0x00203f20` and `0x00203e82`, respectively.

In either case j advances by two words from 0 to 126, giving **64 butterflies**. Their inputs are pairs at j and j+128, with j+256 and j+384 present only for N=512. The outputs overwrite the same pairs. These last loops use **no coefficient loads or fused products**. Each addition and subtraction below rounds independently to binary32; negation is a sign flip.

```text
radix2_forward(A, B):
    return (A.re+B.re, A.im+B.im), (A.re-B.re, A.im-B.im)

radix2_inverse(A, B):
    return (A.re+B.re, -A.im-B.im), (A.re-B.re, B.im-A.im)

radix4_forward(A, B, C, D):
    return B4(A, B, C, D)

radix4_inverse(A, B, C, D):
    p = A.re+B.re; q = -A.im-B.im
    r = C.re+D.re; s = C.im+D.im
    u = A.re-B.re; v = B.im-A.im
    x = C.re-D.re; y = C.im-D.im
    return (p+r, q-s), (u-y, v-x), (p-r, q+s), (u+y, v+x)
```

B4 is the [ordinary four-pair radix-4 map](cp0-fft-first-radix4-stage.md#block-geometry-and-common-butterfly). Forward radix-2 stores are at `0x00203c96..0x00203cc0`, inverse at `0x00203ea6..0x00203ed4`. Forward radix-4 arithmetic and stores occupy `0x0020400c..0x002040ae`; the corresponding inverse instructions are at `0x00203f3a..0x00203fe0`. The inverse real parts agree algebraically with the forward map, but the code forms opposite signed imaginary sums and differences **in their shown order**, not by negating the finished buffer afterward.

## Where the final butterfly sits

The forward adapter copies N input words to scratch; the core performs the pair permutation, the first stage, both strided stages, this final butterfly, and the real-bin fold. The adapter returns **N/2+1** complex pairs; it explicitly gives DC and Nyquist positive-zero imaginary words and negates the packed interior imaginary components.

The inverse adapter packs DC and Nyquist into the first two words and conjugates the interior input bins. The core first unfolds the real bins, then performs the pair permutation, the first and both strided stages, and this inverse tail. Outside the core, the adapter multiplies each of the **N** real output words by binary32 **2/N**. No additional real fold runs after the inverse tail.

## Full synthetic check, with an independent DFT

The host input is `x[k]=b32(((37*k+3*N)%109-54)/43)`. The coefficient builders use the stored binary32 π/4 word and the previously checked float argument formation, but calculate sine/cosine by high-precision host series and round each result to binary32. The two rows therefore follow the stored builder layout without assuming that the ideal host trig agrees bit-for-bit with the firmware kernels. The verifier then implements scratch arithmetic and independently compares the forward complex bins with a direct negative-sign DFT of the same input.

| N | SHA-256 of emitted complex f32 words | SHA-256 of reconstructed real f32 words | Largest forward absolute difference vs direct DFT |
| ---: | --- | --- | ---: |
| 256 | `56ad968e4420b8bf065adb8958083114c7aac3b5d8392175bbe4eb93fdea3fc0` | `f08bb522cfc58e23a105a14f574acdab27f0b1cee6d7f4b7b551db913dde296b` | about 6.61e−6 |
| 512 | `fa85d75659e48fd28042462ef06eb4cd4b0fb9e4af4a776ab12f19a1e27ec8a6` | `0044cd0ef5bfef4af12823701d01cc2baa689319ac3fa95c0d62a340f3c64144` | about 9.28e−6 |

The hashes pack all words little-endian. The maximum absolute reconstruction difference from the original synthetic input is exactly **3/2²³** for both sizes. Those are results for this fixture, not general error bounds, and the host rational model does not distinguish signed zeros in intermediate arithmetic. No new data annotations or entry points.

Run the [read-only static verifier](../analysis/verify_cp0_real_fft_forward_inverse.py):

```sh
python3 analysis/verify_cp0_real_fft_forward_inverse.py unpacked.bin
```
