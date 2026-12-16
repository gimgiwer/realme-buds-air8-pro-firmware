# CP slot 8: radix-5 gather and rounded Q31 arithmetic

English | [Русский](cp8-radix5-input-normalization.ru.md) · [Synthesis and fixed-point FFT](cp8-dsp-code.md) · [Rotation and scratch expansion](cp8-synthesis-rotations.md)

In **1.1.0.90** the ordinary CP8 synthesis call reaches a fixed-point FFT with cases for 120, 240 and 480 complex pairs. Each case begins by gathering five spaced pairs and applying a rounded fixed-point scale to every word. The 240-pair case then uses another rounded extraction for its complex products. These are local transform operations, not a reconstruction of decoder frames or evidence of any negotiated mode.

See also: [LHDC v5 three-way combination and signed shifts](cp8-radix3-combination.md).

See also: [LHDC v5 symmetric radix-5 outputs](cp8-radix5-symmetric-outputs.md).

## Gather and scale in all three size cases

The [ordinary synthesis path](cp8-synthesis-rotations.md) enters the transform at `0x00207610 → 0x00203d50 → 0x00201940`. It branches on the complex length R at `0x00201944..0x0020195a`. For a byte p read from the existing [permutation](cp8-data-map.md#channel-lookup-transform-layout-and-numeric-tables), let `M=R/5`. The branch copies the full pairs `input[p+j*M]` for j=0 through 4 into a 40-byte consecutive work group. The spacing below is in **bytes** because each complex pair holds two 32-bit words. The permutation selects p; it does not itself supply five independent indices for that group.

| R | M | Consecutive source spacing | Gather and first rounded multiply |
| ---: | ---: | ---: | --- |
| 120 | 24 | `0xc0` | `0x00202606..0x0020265a`, `0x00202656..0x0020266e` |
| 240 | 48 | `0x180` | `0x0020199e..0x002019fe`, `0x002019fa..0x00201a14` |
| 480 | 96 | `0x300` | `0x002030de..0x00203132`, `0x0020312e..0x00203148` |

Both components of all five gathered pairs are scaled the same way. The signed multiply accumulates into a 64-bit value initialized to `0x0000000040000000`, and the code extracts bits 31–62 of that sum. Define `H(S)` as this bias-and-extract operation applied to the 64-bit product or combined product S. The multiplier is exactly **`0x19999999`**, not a division instruction. The multiplier words at `0x03b660/0x03aa04/0x03c138` are already annotated. The corresponding stores of the last scaled component in the checked groups are at `0x00202792/0x00201b68/0x00203292`.

For example, the input words +2 and −2 both scale to 0; +3 and −3 become +1 and −1. With the larger but representable input **1073741823**, the operation yields **214748364**, whereas rounding the exact mathematical quotient by 5 to nearest would yield **214748365**. The bias also distinguishes H from the [unbiased Q31 extraction](cp8-synthesis-rotations.md#fixed-point-path-before-overlap) used for the pre- and post-rotations outside the FFT.

## One 240-pair butterfly: where rounding happens

For the traced 240-pair branch, `0x00201a1c` loads the twiddle array from transform state +0x108, and `0x00201b6c` reads its first pair, called t. The scaled base lane is kept without this complex multiplication. For the other lanes, the sign words and high-word corrections beginning at `0x00201b70` turn the unsigned partial products into signed 64-bit products. In the first such lane (`0x00201c48..0x00201c94`) the code subtracts the two real products with borrow, or adds the imaginary products with carry. Only then does it add the half bias and propagate carry before extraction. It is not two independently rounded scalar products.

The corresponding complex products for the next three lanes are at `0x00201c96..0x00201ce2/0x00201ce6..0x00201d3e/0x00201d4e..0x00201da8`. The zero-index output of this **local butterfly** sums the already rounded nonbase pairs and the scaled base pair, storing consecutive words at `0x00201dc0/0x00201dc8`. The word adds are modulo 2³². This is not a statement about the final transform's DC bin or the other butterfly outputs.

C-like reconstruction, where operations on product bit patterns wrap modulo 2⁶⁴ and `add32` acts componentwise:

```c
// m64 returns the bits of a signed 32x32 product as uint64_t.
// H adds the half-ULP bias in 64 bits, then selects bits 31..62.
for (j = 0; j < 5; ++j) {
    a[j].re = H(m64(input[p + j*M].re, 0x19999999));
    a[j].im = H(m64(input[p + j*M].im, 0x19999999));
}
// R = 240 path, one local butterfly.
v[0] = a[0];
for (j = 1; j < 5; ++j) {
    v[j].re = H(m64(a[j].re, t.re) - m64(a[j].im, t.im));
    v[j].im = H(m64(a[j].re, t.im) + m64(a[j].im, t.re));
}
y0 = add32(add32(v[1], v[4]), add32(v[2], v[3]));
y0 = add32(y0, v[0]);
```

A host-only illustration uses five gathered pairs `[(5,0),(5,5),(0,0),(0,0),(0,0)]` and the synthetic twiddle `t=(0x40000000,0x40000000)`. The first two pairs scale to (1,0) and (1,1). The rounded complex product of the second is **(0,1)**; rounding both imaginary products individually would give 2 instead of 1. Thus the local zero-index pair is **(1,1)**. The synthetic twiddle is supplied to show rounding order, not to assert the stored or generated value of any particular firmware coefficient.

There are no new byte annotations or entry points. The [checker](../analysis/verify_cp8_radix5_input_normalization.py) pins the stock image, typed literals, gather and multiply instructions and host fixtures without executing firmware.

```sh
python3 -B analysis/verify_cp8_radix5_input_normalization.py unpacked.bin
```
