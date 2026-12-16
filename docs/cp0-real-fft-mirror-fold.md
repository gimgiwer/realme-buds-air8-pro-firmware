# CP0 Real FFT: Exact Mirror-Bin Folding

English | [Русский](cp0-real-fft-mirror-fold.ru.md) · [Real FFT constructor and adapters](cp0-audio-transform.md) · [Voice inverse transform and overlap](xip-stft-synthesis-lanes.md)

Stock **1.1.0.90**. The linked Vocplus real FFT for effective N=256 or 512 uses a separate real-bin stage around the complex transform. The forward stage folds pairs after the complex work; the inverse stage unfolds before the pair permutation and the complex stages. This reconstructs that middle step and its two end bins. It is not a reconstruction of every complex butterfly or a claim of bit-exact round-trip behavior.

See also: [CP0 FFT: reordering complex pairs](cp0-fft-pair-permutation.md).

## Which pairs and which coefficient row

Let K=N/2 and M=N/4. The constructor supplies M to both row builders at `0x002041de` and `0x002041ea`. The first stores M in metadata word 0 at `0x00203afe`; the second stores M in word 1 at `0x00203ba6`. The second row **C** starts N bytes after the first at `0x002041e2`. This is a generated binary32 row, not another stored coefficient blob. The core at `0x00203c2c` reads both metadata words and forms stride **(2M)/K=1** for these two sizes. Its forward endpoints for the two sizes pass the quotient through `0x00203cd2` or `0x002040b2`, and the inverse computes it at `0x00203dc0`.

Each iteration pairs scratch complex indices **k and K−k**, for **k=1..M−1**. On the coefficient side it uses C[k] ascending and C[M−k] descending. On the scratch side it loads both old pairs, moves the two pointers inward by one complex word pair, and writes both outputs before moving to the next k. This makes **63 paired iterations for N=256** or **127 for N=512**. Neither loop consumes C[0] or treats bin M as a pair with itself.

## Two different operand signs

Use b32 for one binary32 rounding and fma32 for one fused rounding of product and addend. The formula below covers the ordinary finite input domain. The leading signed products are rounded separately before their respective fused sums. The two imaginary outputs use a different subtraction direction in the inverse.

```text
D = b32(left.re - right.re)
S = b32(left.im + right.im)
W = b32(0.5 - C[M-k])
A = C[k]

forward:
    P = fma32(W, D, -b32(S*A))
    Q = fma32(W, S,  b32(D*A))
    left  = (b32(old_left.re - P),  b32(old_left.im - Q))
    right = (b32(old_right.re + P), b32(old_right.im - Q))

inverse:
    P = fma32(W, D,  b32(S*A))
    Q = fma32(W, S, -b32(D*A))
    left  = (b32(old_left.re - P),  b32(Q - old_left.im))
    right = (b32(old_right.re + P), b32(Q - old_right.im))
```

Forward witnesses are `0x00203d04..0x00203d6e`: `VNMUL` forms the leading term of P; Q starts from the positive product. Inverse witnesses are `0x00203df8..0x00203e60`: P starts positive and Q uses `VNMUL`. The [existing adapter](cp0-audio-transform.md) negates each interior imaginary value when moving from forward scratch to the output descriptor, and again when packing an input bin for the inverse. The formulas above operate on **scratch**, so adding that adapter sign inside the mirror stage would be wrong.

## DC, Nyquist and the middle bin

After the forward mirror loop, `0x00203d70..0x00203d84` replaces scratch words 0 and 1 with **b32(re0+im0)** and **b32(re0−im0)**. Those are the real DC and Nyquist words at the adapter boundary. The forward mirror loop leaves scratch bin M alone.

Before the inverse mirror loop, `0x00203d8e..0x00203db8` calculates **t=b32(b32(DC−Nyquist)×0.5)** and writes **(b32(DC−t), −t)** to scratch words 0 and 1. This is not a separately evaluated half-sum. After all inverse pairs, `0x00203e62..0x00203e6c` negates just scratch word K+1, the imaginary component of bin M, before invoking the pair permutation.

## Synthetic checks

With old left **(3,−5)** and old right **(−2,7)** and synthetic C[k]=**0.25**, C[M−k]=**0.125**, the two directions produce the following scratch words. These coefficients test the arithmetic and are not claimed as generated stock table entries.

| Direction | Left pair | Right pair |
| --- | --- | --- |
| Forward | (1.625, −7) | (−0.625, 5) |
| Inverse | (0.625, 4.5) | (0.375, −7.5) |

With synthetic inverse DC/Nyquist words **`0x3f800000`** and **`0xbf7fffff`**, writing DC−t produces **`0x00000000`**, whereas computing (DC+Nyquist)/2 separately produces **`0x33000000`**. The imaginary word is **`0xbf800000`**. A second fixture checks the fused mirror calculation: for old pairs (1.3,1.3), (−1.7,1.3), and synthetic coefficient words from 0.33 and 0.13, the forward scratch imaginary values are **`0xbf26e97a`** instead of **`0xbf26e978`** when the multiply in Q is rounded early. All decimal inputs here are rounded to binary32 before use.

No new data annotations or entry points. Run the [read-only static verifier](../analysis/verify_cp0_real_fft_mirror_fold.py):

```sh
python3 analysis/verify_cp0_real_fft_mirror_fold.py unpacked.bin
```
