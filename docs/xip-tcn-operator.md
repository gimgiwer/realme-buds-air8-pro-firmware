# Main XIP and CP0: four-lane TCN projection

[Русский](xip-tcn-operator.ru.md) · [Operator index](init-audio-state.md#operator-index)

The compiled TCN entry sets up binary32 scratch, then runs a signed-halfword projection through a CP0 veneer before handing scratch to a separate live callback. This is a static trace of the ordinary matching formats and data path. It does not identify a live model, temporal-state update, activation result or device behavior.

## Registration and setup

The previously indexed 12-byte descriptor at file `0x207420` has ID `0x0004` and constructor word `0x0c10abf9` at file `0x207424`. Register-all index 3 at file `0x242dbc` selects `0x2c21f420`; the separate four-entry list does not contain it.

The constructor starts at `0x0c10abf8`. At `0x0c10ac08` it sets instance O+0x44 to the run pointer `0x0c10ac59`. It copies a local arena record and asks `0x0c106ba0` for `4*P` bytes with alignment 16 at `0x0c10ac24`, then stores the result at O+0x28. P is the unsigned configuration halfword at +0x02; the run later describes its scratch as P binary32 values.

## Addressing and CP handoff

The run starts at `0x0c10ac58`. The table pointer at O+0x18 leads to 20-byte bindings. Each first word selects a view; its data base is at view+0x04, and its type and signed scale halfwords are at view+0x0c and view+0x10. The bound data address is the base plus the sum of the binding words at +0x04 and +0x08, multiplied by the high byte of the type halfword. The first binding selects the input; the last (`O.count-1`, count at O+0x12) selects the output. Address witnesses are `0x0c10ac76..0x0c10acc8` and `0x0c10ace8..0x0c10ad14`.

The call at `0x0c10acd0` crosses veneer `0x0c1b55c0` to dispatcher `0x00201aec`. The ordinary identified selector pair is type `0x0200` and selector `0x010d`, both taken from the auxiliary record at O+0x1c. That pair tail-branches at `0x00201b26` to projection `0x00201918`. The first four arguments are input pointer, packed coefficient bank pointer, binary32 addend pointer and scratch pointer. The two middle pointers come from auxiliary +0x04 and +0x24; no external model data is needed to identify these uses.

| Kernel input | Origin and role |
| --- | --- |
| K | Configuration unsigned halfword +0x04, input segments per output group |
| S | Configuration signed halfword +0x06 times first binding word +0x10, source step in halfwords |
| L | Configuration unsigned halfword +0x00, extent grouped into four input halfwords |
| P | Configuration unsigned halfword +0x02, number of scratch values in the ordinary layout |
| scale | Input and auxiliary signed scale halfwords at +0x10 give `q=30-f_in-f_bank`; the wrapper forms binary32 `1.0f/(float)(1u<<q)` for the representable range |

## Four-lane projection

For positive matching K, L and P, with P a multiple of four, the CP0 kernel processes P/4 output groups and G=(L+3)/4 packed input groups per segment. Each input group consumes four halfwords (eight bytes), while each packed bank group holds four such coefficient groups (32 bytes). The bank advances to the next output group after all K segments; the input starts again at its original address. The outer and inner stepping witnesses are `0x0020194e..0x00201982` and `0x00201a9a..0x00201ac2`.

For each lane, `SMUAD` sums two signed-halfword products twice; a signed saturating `QADD` adds each pair in order to the signed 32-bit accumulator. The witnesses at `0x00201a3a..0x00201aa8` also show that all four lanes use the same four input samples with different coefficients. At `0x002019a2..0x00201a04` the kernel converts the accumulators to binary32, applies a fused scale-and-add with one addend per lane, and stores the four floats. It returns at `0x00201a0c`. The following sketch describes the included ordinary arithmetic; the example keeps each pair sum representable.

```c
for (int g = 0; g < P/4; ++g) {
    int32_t a[4] = {0, 0, 0, 0};
    for (int k = 0; k < K; ++k)
        for (int t = 0; t < G; ++t)
            for (int j = 0; j < 4; ++j) {
                const int16_t *x4 = x + k*S + 4*t;
                const int16_t *w4 = w + 16*((g*K+k)*G+t) + 4*j;
                int32_t d0 = dual_signed_halfword_product(x4, w4);
                int32_t d1 = dual_signed_halfword_product(x4+2, w4+2);
                a[j] = sat32((int64_t)a[j] + d0);
                a[j] = sat32((int64_t)a[j] + d1);
            }
    for (int j = 0; j < 4; ++j)
        scratch[4*g+j] = fmaf(scale, (float)a[j], add[4*g+j]);
}
```

Synthetic example: two segments have samples (1, 2, 3, 4) and (5, 6, 7, 8), separated by a five-halfword step. Use bank rows ((1,0,0,0), (0,0,1,0), (1,1,1,1), (0,0,0,0)) for the first segment and ((0,1,0,0), (0,0,0,−1), (0,0,0,0), (0,1,1,0)) for the second. The accumulators are (7, −5, 10, 13). Two scale fields of 14 give scale 1/4; addends (0, 0.5, −1, 2) yield scratch (1.75, −0.75, 1.5, 5.25).

## Output continuation

After CP0 returns, the wrapper presents scratch to the callback at O+0x40 as a temporary descriptor with pointer, count P and tag `0x0403`. The destination descriptor supplies the rebased output pointer, count P, and the type and signed scale from the last view. At `0x0c10ad22` the optional third argument is null; selector 7 at O+0x0e instead calls at `0x0c10ad4c` with a small additional record containing P, auxiliary halfwords +0x4c/+0x50, and the auxiliary word at +0x44. Both returns are followed by explicit wrapper status 0. The installed callback and actual final output samples are outside this trace.

## Checked file spans

| Unpacked range | Evidence |
| --- | --- |
| `[0x01ec10,0x01ec14)` | Zero accumulator constant referenced at `0x00201968` |
| `[0x0f2c48,0x0f2c58)` | Constructor run pointer and three adjacent status-path literals loaded by the constructor |
| `[0x19d5cc,0x19d5d0)` | CP0 dispatcher pointer, `0x00201aed` |

These three ranges add 24 bytes. The descriptor, its name and its register-all pointer are already typed. Run `python3 -B analysis/verify_xip_tcn_operator.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_tcn_operator.py) checks concrete instructions and words in the pinned image and separately evaluates synthetic rows without running the firmware.
