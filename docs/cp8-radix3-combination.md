# CP slot 8: the 240-pair radix-3 combination

English | [Русский](cp8-radix3-combination.ru.md) · [Radix-5 input normalization](cp8-radix5-input-normalization.md) · [Synthesis rotations](cp8-synthesis-rotations.md)

In **1.1.0.90** the CP8 transform's **240-complex-pair** case combines three completed local radix-5 groups with a rounded fixed-point radix-3 butterfly. This is an intermediate stage. The first of its three outputs is not necessarily the final FFT's DC bin, and the same geometry is not asserted for the 120- or 480-pair branches.

See also: [LHDC v5 final radix-4 stages](cp8-radix4-final-combination.md).

## Three source lanes, five positions

The preceding [radix-5 stage](cp8-radix5-input-normalization.md) lays out five consecutive complex pairs per group. The scratch record advances by 40 bytes at `0x0020198c..0x00201992`. Once its local group counter reaches **3**, `0x00201f72..0x00201f80` starts the radix-3 path. Relative to the resulting pointer, the three complex pairs at a position start at offsets −8, +0x20 and +0x48: successive lanes are therefore **40 bytes** apart. The loads at `0x00201fac/0x00201fb4/0x00201fc2/0x00202018/0x00202032` and the advancing pointer at `0x002020ec` show the same position in the three consecutive groups. The twiddle loop begins with one pointer at array +0x80, advances it by 0x80 after each position, and stops when it reaches array +0x300 (`0x00201f98..0x00201fa4/0x002020a6..0x002020a8/0x002021cc..0x002021d8`). Thus there are five positions, k=0–4.

Each of the six input words is first multiplied by the exact third-scale word **`0x2aaaaaaa`** (`0x00201fb6`, already annotated at file `0x03af24`). It uses the same rounded extraction H as the preceding radix-5 stage: add `0x40000000` to the 64-bit signed product and take bits 31–62. All six products occur at `0x00201fba/0x00201fc8/0x00201fd8/0x00201ffe/0x00202020/0x0020203a`. These words are scaled separately before any two-lane sum, not scaled once after the sum.

## Twiddle reads and butterfly signs

The twiddle pointer is the generated table at transform state +0x108, loaded at `0x00201f84`. At position k the scaled second lane is multiplied by complex pair `twiddle[16k]`: the load at `0x0020205c` reads the advancing pointer minus 0x80. The third lane uses `twiddle[32k]`: `0x00201f88..0x00201fa6` builds two relative address bases; the reads at `0x00202090/0x0020209a` double the advancing pointer and resolve to byte offsets 256k and 256k+4 from the twiddle base. Each complex product uses one bias after the real difference or imaginary sum (`0x002020de..0x00202120/0x0020212a..0x0020216c`), not one bias per partial product. The common rotary scalar e is the **imaginary word of twiddle[80]**, from offset +0x284 at `0x00201f92`. It is read from the generated table, not a separately stored coefficient.

For the resulting pairs u and v, the code forms their word-wise sum and difference. It multiplies each difference component by e with H at `0x00202180..0x0020219c`. Both sums are halved with a signed arithmetic right shift inside the subtraction at `0x002021a0/0x002021b0`: an odd negative sum of −1 becomes −1, not 0. The output signs follow the six stores at `0x002021a6/0x002021c2/0x002021c8/0x002021ca/0x002021d0/0x002021d6`. The output slots are the same three lane positions.

C-like reconstruction, with `scale_third` applying H to each signed product with `0x2aaaaaaa` and `cmul_round` using one H per combined complex component:

```c
// H(S) = bits 31..62 of (S + 0x40000000), with a 64-bit bit-pattern wrap.
// add32/sub32 wrap each component. asr1 is a signed arithmetic shift.
for (k = 0; k < 5; ++k) {
    a = scale_third(group[0][k]);
    b = scale_third(group[1][k]);
    c = scale_third(group[2][k]);
    u = cmul_round(b, twiddle[16*k]);
    v = cmul_round(c, twiddle[32*k]);
    sum = add32(u, v);
    diff = sub32(u, v);
    mid = sub32(a, asr1(sum));
    q = {H(m64(diff.re, e)), H(m64(diff.im, e))};
    output[0][k] = add32(a, sum);
    output[1][k] = {sub32(mid.re, q.im), add32(mid.im, q.re)};
    output[2][k] = {add32(mid.re, q.im), sub32(mid.im, q.re)};
}
```

For a host-only example, let the original three pairs be **(3,−3), (3,−3), (−3,3)**, and use synthetic twiddles **(0x7fffffff,0)** and **(0x40000000,0x40000000)** and e=−0.5 in Q31. The scaled base is (1,−1), and the rounded products of the other lanes are u=(1,−1), v=(−1,0). The sum's imaginary word is −1. With the arithmetic shift its half remains −1, giving **(1,−2), (0,−1), (2,1)**. Truncating the halved sum toward zero instead would change the last two imaginary words to −2 and 0. The synthetic coefficients illustrate the arithmetic, not measured firmware output.

The code, the third-scale literal and the table-generation path were already mapped. No new byte spans or entry points are added. The [checker](../analysis/verify_cp8_radix3_combination.py) pins the stock image and verifies the instructions and synthetic fixtures without executing firmware.

```sh
python3 -B analysis/verify_cp8_radix3_combination.py unpacked.bin
```
