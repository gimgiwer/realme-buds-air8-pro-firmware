# CP8: exact Q20 spectral products and scalar tails

English | [Русский](cp8-spectral-q20-products.ru.md) · [Scaling and later spectral fill](cp8-spectral-zero-run-fill.md) · [CP8 synthesis overview](cp8-dsp-code.md)

Stock **1.1.0.90** CP8 scales a positive-length interval of signed spectral words before synthesis. A rounded binary32 conversion comes before the fixed-point conversion; the product store then extracts bits rather than rounding toward zero or saturating. This page starts with an **already selected synthetic table word** and ordinary checked interval bounds. It does not interpret how the stock table is prepared or how incoming data is handled.

## Calculate the integer multiplier

The ordinary call at `0x00205858` goes to `0x00204628`. The sign comparison at `0x00204662` tests a separate local control, not the sign of the table word. It selects one of two scales using the existing binary32 words in `[0x03d4a4,0x03d4ac)`. For a selected signed word A and the finite convertible examples here:

```text
scale = 2^-20 for the nonnegative branch, or 2^-30 for the negative branch
f = RN32(RN32(A) * scale)
Q = trunc_s32(f * 2^20)  # signed fixed-point VCVT, not another stored float
```

`RN32` rounds one operation to binary32. The two loads and conversions are at `0x00204672..0x0020467a` and `0x0020477e..0x00204786`. They rejoin before `0x00204692`, which does the same signed 20-fraction-bit conversion in both cases. In a synthetic nonnegative-branch example, A=16,777,217 becomes Q=16,777,216 because the first conversion rounds away the low bit. With the smaller scale, synthetic A=±1,048,575 gives Q=±1,023, not ±1,024.

## Complete groups of four, then exactly the remainder

With a valid start below both the group's end and the positive bound B, the pointer starts at the supplied start and the length is `min(end,B)−start` (`0x00204680..0x002046a8`). The caller's later fill is a different step. In this routine the four-word loop at `0x002046c4..0x0020470c` updates the spectral words in place, by the same product on all lanes:

```text
P = signed64(x[i]) * signed64(Q)
x[i] = signed32(low32(P arithmetic_shift_right 20))
```

The instructions `SMULL`, low-half shift right by 20 and high-half shift left by 12 implement bits **20 through 51 inclusive**. The tail length is the low two bits of the interval length. Tail zero skips all scalar writes. With at least one tail word it stores at `0x0020472c`; it reaches the second at `0x00204746` only for two or three words, and the third at `0x0020475a` only for three. All seven store forms use the same signed-product extraction.

## Finite host controls

Take the prepared synthetic A=1,048,575 through the smaller scale, giving Q=1,023. With start 1 and a group ending at 9, set B to 5, 6, 7 or 8. This selects exactly one four-word group and respectively zero, one, two or three scalar stores. For B=6 and selected input [−1,1,−1048576,1048576,1048577], the result in that half-open interval is [−1,0,−1023,1023,1023]. The neighboring words do not change.

The first product, −1×1,023, gives −1 with the observed extraction, whereas truncating the shifted mathematical value toward zero gives 0. In an isolated arithmetic example with x=2^29 and Q=5×2^20 the stored word is `0xa0000000` (signed −1,610,612,736), not the positive signed saturation endpoint. These are storage arithmetic examples, not a measurement of output PCM or of native spectral levels.

The [checker](../analysis/verify_cp8_spectral_q20_products.py) pins the stock image, existing literals and exact conversion/product/interval instructions. No new data annotations or walker roots are added.

```sh
python3 -B analysis/verify_cp8_spectral_q20_products.py unpacked.bin
```
