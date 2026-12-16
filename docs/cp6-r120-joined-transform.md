# CP slot 6: checking the joined 120-pair transform

English | [Русский](cp6-r120-joined-transform.ru.md) · [Mixed-radix gather](cp6-dsp-code.md#exact-gather-and-transpose) · [First-stage radix-8](cp6-radix8-butterfly.md) · [Complete local radix-15](cp6-radix15-mixed-outputs.md)

In stock **1.1.0.90** CP6, the synthesis length 240 takes a **120-complex-pair** path. In addition to its input gather and intermediate transpose, this transform has a dedicated **output scatter**. The scatter restores natural frequency order before the separate post-rotation. With that scatter, the recovered binary32 butterfly arithmetic agrees with an independent, unnormalized forward DFT on the four checked host inputs. This is the transform scratch only, not the surrounding MDCT rotation, normalization or overlap stage.

See also: [LLAC rotations around the 120-pair transform](cp6-r120-rotation-wrapper.md).

## The exact output scatter

The final size-240 second-stage call at `0x00205d9a` finishes the eighth in-place 15-pair group. Let n = 0–7 index these groups and m = 0–14 the output position within each group. The following straight-line copy reads from r5 and writes to r4. It maps the source **15n+m** to output **(8m+15n) mod 120** without changing either binary32 word. The move instructions are at `[0x00205d9e,0x0020649e)`; the branch at `0x0020649e` rejoins the common post-rotation at `0x00203a96`.

The whole checked instruction span is `[0x03235a,0x032a5e)` in the unpacked file. The checker verifies each read and its matching write by register, displacement and address, including source word +`0x3b8`, moved earlier than the final word +`0x3bc`. It counts **240 reads and 240 writes**, with each source and destination used exactly once. For example, n=1 and m=0 move the pair at source +`0x78` to output +`0x78`. The final source pair at +`0x3b8` goes to output +`0x308`, not the last output pair.

## Joining the transform

The [checked gather and transpose](cp6-dsp-code.md#exact-gather-and-transpose), the [radix-8](cp6-radix8-butterfly.md), and all fifteen [radix-15 outputs](cp6-radix15-mixed-outputs.md) join as follows:

```text
grid[i][j] = input[(16*i - 15*j) mod 120]   # i=0..14, j=0..7
A[i] = forward_radix8(grid[i])
column[n][i] = A[i][n]                    # n=0..7
B[n] = forward_radix15(column[n])
output[(8*m + 15*n) mod 120] = B[n][m]    # m=0..14
```

The indexing follows directly from the forward DFT sign. For input index p=(16i−15j) mod 120 and output frequency k, the factors of exp(−2πipk/120) use orders **(2k mod 15)** in i and **(−k mod 8)** in j. At k=(8m+15n) mod 120 these are m and n respectively. The scatter is therefore **not** another magnitude operation or permutation chosen to optimize the host comparison.

## Independent host checks

The replay uses the checked local formulas and the stored coefficient words. To avoid a second rounding for fused operations on the joined inputs, its host implementation forms an exact rational multiply-and-add and rounds directly to the nearest, ties-to-even binary32 value. The comparison separately evaluates a direct 120-point forward DFT without the firmware permutations, the coefficient pools or the staged formulas.

| Synthetic input | Largest absolute difference in a real or imaginary component |
| --- | ---: |
| Complex impulse (3,−2) at index 17 | 0.00000110 |
| Constant (2,−3) | Below 0.000000000003 |
| Positive complex tone at bin 17 | 0.00000322 |
| Mixed deterministic complex sequence | 0.00001766 |

All **240 components** are compared for each input. The positive tone peaks at bin **17**, not 103, and the constant vector has DC pair **(240,−360)**, confirming that this portion of the path is unnormalized. Replacing the scatter by a sequential copy moves the tone peak to **bin 109**, which is a negative control for the order. The differences are for these examples, not a universal bound or measurements of audio output.

The [checker](../analysis/verify_cp6_r120_joined_transform.py) pins the stock image and checks the exact scatter and host results. It does not execute firmware, claim the 110-pair branch, or account for the separate input and output rotations. No byte annotations or code roots are added.

```sh
python3 -B analysis/verify_cp6_r120_joined_transform.py unpacked.bin
```
