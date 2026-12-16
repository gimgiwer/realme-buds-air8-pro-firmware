# CP slot 8: the two final radix-4 merges for 240 pairs

English | [Русский](cp8-radix4-final-combination.ru.md) · [Radix-5 entry](cp8-radix5-input-normalization.md) · [Radix-3 combination](cp8-radix3-combination.md) · [Synthesis rotations](cp8-synthesis-rotations.md)

In **1.1.0.90**, the checked **240-complex-pair** CP8 transform uses two distinct final radix-4 merges. Both scale each input before multiplying three of the four lanes by twiddles. The transform-state flag changes the cross-term signs and swaps Y1 and Y3, leaving the layout, scales and the other outputs unchanged. This is the local transform stage, not PCM output or proof of an active codec configuration.

See also: [LHDC v5 comparison with a direct 240-point transform](cp8-r240-numeric-check.md).

## Where the two merges occur

The ordinary synthesis call reaches the 240 case through `0x00207610 → 0x00203d50 → 0x00201940`. The [radix-5 gather](cp8-radix5-input-normalization.md) and [radix-3 stage](cp8-radix3-combination.md) produce a working group of **15 pairs**. After four such groups, the counter at `0x002021dc..0x002021ea` enters the first radix-4 merge. The tail at `0x002025a8..0x002025b2` increments a second counter and resets the first; once four of the resulting **60-pair** groups are complete, `0x00201984..0x00201988` enters the second merge. This follows the actual sequence 5 × 3 × 4 × 4, not merely the fact that their product is 240.

| Merge | Same-position lanes | Twiddle indices for the three nonbase lanes | Setup and loop |
| --- | --- | --- | --- |
| First, 15 positions | `k, k+15, k+30, k+45` | `4k, 8k, 12k` | `0x002021ee..0x0020221a`, advance/stop `0x00202238..0x0020224a` |
| Second, 60 positions | `k, k+60, k+120, k+180` | `k, 2k, 3k` | `0x002023d0..0x002023f6`, advance/stop `0x00202410..0x00202422` |

For the first merge the working cursor starts one pair past lane 0: memory offsets −8, +0x70, +0xe8 and +0x160 give strides of 120 bytes. The cursor advances by one pair until its initial value plus 120 bytes. For the second, the corresponding offsets −8, +0x1d8, +0x3b8 and +0x598 give strides of 480 bytes and the cursor advances to its initial value plus 480 bytes. Each merge writes the four results to those same positions.

The first setup loads the generated twiddle base t from transform state +0x108. Its first-lane pointer starts at `t+0x20`, advances by 0x20 per position and is read minus 0x20. The second lane doubles this pointer and adds the run-relative bases `−t−0x40` and `−t−0x3c` for the real and imaginary words. The third uses a separate pointer, starts at `t+0x60`, advances by 0x60 and is read back relative to that stride (`0x002022a0..0x002022ca`). In the second merge the corresponding first- and third-lane strides are 8 and 24 bytes, and the doubled pointer uses `−t−0x10` and `−t−0x0c` (`0x00202478..0x002024a2`). These give the pair indices in the table, not a constant shared by all twiddle reads.

## Quarter scaling, rounded products and the sign branch

Both merges first apply **arithmetic shift right by 2** to all eight input words (`0x0020224e..0x0020229c` and `0x00202426..0x00202474`). This keeps the sign of a negative odd word: −1 remains −1, not 0 as with division truncated toward zero. It is not the rounded reciprocal multiply used in the radix-3 and radix-5 stages. The three nonbase lanes then use the same rounded complex multiplication as the earlier stages: combine the two signed products for each component in 64 bits, add `0x40000000`, then extract bits 31–62. The first merge's three products start at `0x002022c6/0x0020230a/0x0020234c`; the second's at `0x0020249e/0x002024e2/0x00202524`.

The base lane stays unrotated. Subsequent additions and subtractions use low 32-bit words. Both merges write Y0 and Y2 before testing transform state +4 (`0x00202392..0x002023b2` and `0x0020256a..0x0020258a`). For the checked initialization the factory receives 0 in r1 at `0x00207318..0x00207320` and writes it to state +4 at `0x002016b0`. Zero then takes the Y1/Y3 signs at `0x002023b6..0x002023ca` and `0x0020258e..0x002025a2`. Nonzero instead takes `0x00202220..0x00202234` and `0x002023f8..0x0020240c`, exchanging those two results. This is the compiled sign selection; it does not identify a user-facing mode.

C-like reconstruction for each merge, where `asr2` shifts each signed component and `cmul_round` rounds once per combined complex component:

```c
// For the first merge (L, stride) = (15, 4); for the second, (60, 1).
// All complex additions/subtractions below wrap each signed word modulo 2^32.
for (k = 0; k < L; ++k) {
    for (j = 0; j < 4; ++j)
        a[j] = asr2(input[k + j*L]);
    u = cmul_round(a[1], twiddle[stride*k]);
    v = cmul_round(a[2], twiddle[2*stride*k]);
    w = cmul_round(a[3], twiddle[3*stride*k]);
    A = add32(a[0], v);
    B = sub32(a[0], v);
    C = add32(u, w);
    D = sub32(u, w);
    Y0 = add32(A, C);
    Y2 = sub32(A, C);
    Y1 = {add32(B.re, D.im), sub32(B.im, D.re)};
    Y3 = {sub32(B.re, D.im), add32(B.im, D.re)};
    if (flag != 0)
        swap(Y1, Y3);
    output[k]       = Y0;
    output[k + L]   = Y1;
    output[k + 2*L] = Y2;
    output[k + 3*L] = Y3;
}
```

For a host-only example use four original pairs **(−1,3), (4,0), (8,0), (0,4)** and synthetic twiddles **(0x7fffffff,0)** for all three products. After the shifts, the base is (−1,0) and the other lanes remain (1,0), (2,0), (0,1) after their rounded products. With flag zero the outputs in slot order are **(2,1), (−4,−1), (0,−1), (−2,1)**. Nonzero swaps only the second and fourth pairs. The example uses explicit synthetic coefficients, not claimed stock table values.

The addressed instructions and generated-twiddle setup were already mapped. No new byte spans or entry points are added. The [checker](../analysis/verify_cp8_radix4_final_combination.py) pins the stock image, instruction and pointer witnesses and synthetic arithmetic without running firmware.

```sh
python3 -B analysis/verify_cp8_radix4_final_combination.py unpacked.bin
```
