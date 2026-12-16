# Main upper RAM: forward real-FFT mirror fold

English | [Русский](upper-ram-real-fft-forward-fold.ru.md) · [Float FFT entries and tables](upper-ram-audio.md) · [Ear-scan spectrum](xip-ear-scan-spectrum.md) · [Separate CP0 fold](cp0-real-fft-mirror-fold.md)

The Main upper-RAM transform in stock **1.1.0.90** turns the reordered complex transform of even/odd sample pairs into a packed real spectrum. This note traces only that final forward fold, its four ordinary caller/initializer links and its output layout. It does not reconstruct the preceding upper-RAM butterflies, the inverse branch or a measured earbud response.

## Where the forward fold starts

The ear-scan caller sets direction zero at `0x0c092376` and calls the raw transform at `0x0c09237e`. The shared wrapper sets the same direction at `0x0035c120` before its call at `0x0035c12a`. Inside the raw transform, `0x0035d064` routes zero into the forward path. After the established complex worker and swap loop, the tail branch at `0x0035d0e4` passes the reordered complex source and the destination separately to `0x0035cf04`.

The descriptor begins with the **complex length** M as an unsigned halfword, so real length N is 2M. Its `+0x14` word points to the stored real-fold coefficients, not the complex twiddle table. The size initializers select N=128, 256 or 512. The 256-point ear-scan call is separately witnessed; the three stored choices are not a claim that every size is selected in a particular device session.

## Exact finite binary32 arithmetic

At `0x0035cf06..0x0035cf38` the first complex input supplies real part a and imaginary part b. The two endpoint words are produced by doubling b, fusing twice a with the positive or negative doubled b, then multiplying each result by one half. `VFNMS` at `0x0035cf22` forms **2a minus the doubled b**, not the negative of the DC expression. The two writes are output words 0 and 1, respectively.

For interior index k the forward loop reads `Z[k]` and `Z[M-k]`: one cursor moves up eight bytes and the other down eight bytes. The table cursor advances eight bytes too and supplies sine then cosine from row k. The endpoint does not read row zero. The counter starts at M−1 and runs for exactly M−1 pairs, including the center when the two input addresses coincide. Processed input and output buffers are distinct on the checked ordinary paths.

```text
# RN is a separate binary32 rounding; FMA is one fused binary32 operation.
doubled_b = RN(Z[0].im + Z[0].im)
out[0] = RN(0.5 * FMA(Z[0].re, 2, doubled_b))     # DC
out[1] = RN(0.5 * FMA(Z[0].re, 2, -doubled_b))    # Nyquist

for k in 1 .. M-1:
    ar, ai = Z[k]
    br, bi = Z[M-k]
    s, c = table[k]                                 # sine, cosine
    dr, di = RN(br-ar), RN(ai-bi)
    sr, si = RN(br+ar), RN(bi+ai)
    real = FMA(c, si, FMA(s, dr, sr))
    imag = FMA(-s, si, FMA(c, dr, di))
    out[2*k]   = RN(0.5 * real)
    out[2*k+1] = RN(0.5 * imag)
```

The differences and sums are formed at `0x0035cf68..0x0035cf78`. The real path accumulates the sine term first and the cosine term second; the imaginary path adds the cosine term first and subtracts the sine term second. At `0x0035cf88..0x0035cfac` the two separate half multiplications precede the interleaved stores. In ideal real arithmetic this is a real-FFT split; these explicit intermediate roundings are specific to this implementation. The [CP0 implementation](cp0-real-fft-mirror-fold.md) is not bit-equivalent by this identity alone.

## Native and wrapper layouts

In the raw N-word result, DC and Nyquist occupy the first two words; the remaining N−2 words are real/imaginary pairs for k=1 through M−1. For the [analyzer wrapper](upper-ram-audio.md), the nonzero layout option set at `0x0c0e45c4` writes the raw transform to scratch and rearranges it at `0x0035c132..0x0035c158`: word 0 stays first, raw words 2 through N−1 shift one position earlier, and raw word 1 is copied to position N−1. It is a word copy, not another spectral operation. The zero option uses the caller destination directly and skips this rearrangement.

## Host checks

The checker uses the three embedded sine/cosine banks, fingerprints every word of a separate synthetic already-ordered complex input, then compares a second synthetic example to a direct double-precision real DFT. For that second check, a separate ideal complex DFT of the same even/odd pairs supplies inputs rounded once to binary32. Thus the comparison tests the **fold**, not the earlier stock complex butterfly. The maximum absolute component error is about:

| N | Compared bins, including the two endpoints | Max absolute error |
| ---: | ---: | ---: |
| 128 | 65 | 1.553 × 10⁻⁶ |
| 256 | 129 | 1.495 × 10⁻⁶ |
| 512 | 257 | 1.979 × 10⁻⁶ |

For the first fixture, at N=128 and k=2, the stock operation order yields words `0xbfcfbd50` and `0xbeb62a17`. Replacing the four fused operations with separate multiplication and addition yields `0xbfcfbd4f` and `0xbeb62a16`. This distinguishes the arithmetic schedules using ordinary finite inputs; neither result is a device measurement.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Verified Thumb pointer |
| --- | --- |
| `[0x19d60c,0x19d610)` | `0x0035d05d`, raw real FFT entry. |
| `[0x19d6fc,0x19d700)` | `0x0035c105`, wrapper processing. |
| `[0x19debc,0x19dec0)` | `0x0035c089`, wrapper constructor. |
| `[0x19decc,0x19ded0)` | `0x0035d135`, raw size initializer. |

The [checker](../analysis/verify_upper_ram_real_fft_forward_fold.py) pins the stock digest, pointer loads, three already documented coefficient choices and the arithmetic/layout instructions. Only the four pointer words add 16 data bytes; the routines and tables were already mapped. No new roots, firmware execution or device test.

```sh
python3 -B analysis/verify_upper_ram_real_fft_forward_fold.py unpacked.bin
```
