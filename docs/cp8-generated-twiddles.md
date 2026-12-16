# CP slot 8: generation of the complex twiddle table

English | [Русский](cp8-generated-twiddles.ru.md) · [Synthesis context](cp8-dsp-code.md#rotations-window-and-overlap) · [Joined 240-pair host check](cp8-r240-numeric-check.md)

Stock **1.1.0.90** generates the CP8 transform's complex twiddles at setup. It computes a binary64 angle from a widened binary32 literal, selects the angle sign, then calls cosine and sine. Each returned scalar is multiplied by **2³¹−1**, biased by **+0.5** and rounded **toward negative infinity** before conversion to a signed word. This traces the producer of the twiddle pairs used in the ordinary 240-pair transform; the separate joined host check intentionally uses ideal roots instead.

## Angle and table layout

The [ordinary setup](cp8-radix4-final-combination.md#quarter-scaling-rounded-products-and-the-sign-branch) calls `0x00201680` at `0x00207320` with flag 0. The factory stores length **R** and flag at state +0/+4 (`0x002016b0`), and the caller-supplied table pointer at +`0x108` (`0x002016b4`). The generator loops over j from 0 to R−1 (`0x002016c4` and `0x00201780..0x0020178a`). For R = 240 it therefore writes 240 complex pairs in increasing index order. This does not establish which working size is active on hardware.

Both R and j are converted to binary64 by `0x002bb9f8`. At `0x002016e8..0x002016f6` the loop **multiplies j by the stored angle constant first**, then divides the product by R. The memory word pair at file `[0x03a638,0x03a640)` is **−6.2831854820251465** (binary64 bits `0xc01921fb60000000`), the exact widening of binary32 −2π. Flag 0 retains that phase. Nonzero changes the sign bit of its high word at `0x00201700..0x0020170c`. For R = 240 the flag-zero phase is exactly −878453 × j / 2²⁵ in binary64 for these 240 indices. The host angles for j = 48 and j = 96 are −1.2566370964050293 and −2.5132741928100586, before any trig call. The phase difference from ideal −2πj/240 here comes from the stored constant, not from rounding these two arithmetic operations.

Cosine is called directly at `0x00201718` → `0x002c05d0` (RAM2 map alias `0x200c05d0`). Sine is called at `0x0020174e` → CP veneer `0x00209370`, whose odd destination `0x0c1b2e81` enters XIP at `0x0c1b2e80`. Their [local polynomial kernels and quadrant dispatch](ram2-map.md) are separate from the table's scalar quantization. The generator stores cosine at offset 8j and sine at 8j+4 (`0x0020174a/0x00201786`). In the 240-pair path, the [radix-5 outputs](cp8-radix5-symmetric-outputs.md) read generated pairs 48 and 96; later stages use their own indices in this same table.

## The bias and floor are separate

The scale is exactly 2147483647.0 (file `[0x03a630,0x03a638)`, bits `0x41dfffffffc00000`); the bias is exactly 0.5 (high word `0x3fe00000` at file `[0x03a640,0x03a644)`, with a zero low word). The binary64 multiplication and addition occur separately at `0x00201724/0x0020172c` for cosine and `0x0020175a/0x00201762` for sine. Both pass through CP veneer `0x00209310` to floor at `0x0c1b2d78`, then through the separate signed integer conversion at `0x002bc000`.

In the floor helper, negative finite fractional values in the ordinary coefficient range are stepped down before the fractional bits are cleared (`0x0c1b2db4..0x0c1b2dc6` and `0x0c1b2e26..0x0c1b2e68`). A nonzero negative magnitude smaller than one yields −1 (`0x0c1b2e40..0x0c1b2e50`). Thus truncating the biased value directly would be wrong on negative nonintegers. This floor path is not the fixed-point H extraction applied to inputs later in the [radix-5 stage](cp8-radix5-input-normalization.md).

```text
K = -6.2831854820251465   # widened binary32 constant
S = 2147483647.0
theta = b64(b64(j * K) / R)
if flag != 0:
    theta = flip_sign_bit(theta)
quantize(x) = s32_from_integer(floor(b64(b64(x * S) + 0.5)))
twiddle[j] = (quantize(cosine(theta)), quantize(sine(theta)))
```

As a host-only illustration of the scalar operation, supply synthetic trig outputs whose scaled binary64 values are −2.6, −2.5 and +2.5. After adding 0.5 and taking floor, the stored integer examples are **−3, −2, +3** respectively. Direct truncation of the first biased value would yield −2. These examples do not assert the stock bit patterns produced by the sine and cosine kernels.

## Checked file spans

The two new spans record only directly loaded Thumb destinations; the numeric constants above were [already typed](cp8-dsp-code.md#literal-boundaries).

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x042024,0x042028)` | Floor veneer target `0x0c1b2d79`, loaded at `0x00209312`. |
| `[0x042084,0x042088)` | Sine veneer target `0x0c1b2e81`, loaded at `0x00209372`. |

The [checker](../analysis/verify_cp8_generated_twiddles.py) verifies the pinned image, finite-path call order, exact constants, two veneer pointers and independent host arithmetic. It neither regenerates the firmware trig words bit for bit nor runs firmware.

```sh
python3 -B analysis/verify_cp8_generated_twiddles.py unpacked.bin
```
