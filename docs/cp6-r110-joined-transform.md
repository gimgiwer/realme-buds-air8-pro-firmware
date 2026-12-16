# CP slot 6: checking the joined 110-pair transform

English | [Русский](cp6-r110-joined-transform.ru.md) · [Mixed-radix gather](cp6-dsp-code.md#exact-gather-and-transpose) · [Separate 120-pair branch](cp6-r120-joined-transform.md)

The stock **1.1.0.90** CP6 synthesis path for length **220** uses a 110-complex-pair transform. Its [eleven-point](cp6-radix11-butterfly.md) and [ten-point](cp6-radix10-butterfly.md) stages are separated by a transpose, then followed by a dedicated output scatter. With the verified scatter the result is in natural frequency order and matches an unnormalized forward DFT on the four checked finite host inputs. The calculation stops at the transform scratch before the surrounding post-rotation and overlap.

See also: [LLAC rotations and orthonormal type-IV cosine transform](cp6-generated-rotation-replay.md).

## Exact output order

After the last ten-pair call at `0x0020487e`, n = 0–10 selects a contiguous ten-pair group and m = 0–9 selects a position within it. The straight-line copy reads from r5 and writes to r4. It maps source **10n+m** to output **(11m+10n) mod 110**, leaving the real and imaginary words unchanged. The move instructions are at `[0x00204882,0x00204ee2)`. The branch at `0x00204ee2` rejoins the common post-rotation at `0x00203a96`.

The complete half-open file span, including that branch, is `[0x030e3e,0x0314a2)`. The checker verifies **220 source loads and 220 destination stores** and matches each using its register and byte displacement. All source and destination words are visited exactly once. For example, n=1 and m=0 move the pair at source +`0x50` to output +`0x50`; the final source pair at +`0x368` goes to +`0x2c8`, not the final output position.

```text
grid[i][j] = input[(11*i - 10*j) mod 110]   # i=0..9, j=0..10
A[i] = forward_radix11(grid[i])
column[n][i] = A[i][n]                    # n=0..10
B[n] = forward_radix10(column[n])
output[(11*m + 10*n) mod 110] = B[n][m]   # m=0..9
```

The two independent DFT factors explain the order. The gather index p=(11i−10j) mod 110 gives exponents of order **k mod 10** in i and **−k mod 11** in j, for natural output index k. With k=(11m+10n) mod 110 those two indices are m and n. This check is distinct from the different residues and scatter formula in the 120-pair branch.

## Host results and the order control

The joined host calculation uses the stock coefficient words and the checked operation orders. Each fused multiply-plus-add is evaluated as an exact rational and rounded directly to binary32 with nearest-even rounding. The reference separately computes the **unscaled forward DFT** without staged butterflies, firmware coefficient pools or firmware permutations.

| Synthetic input | Largest absolute difference in a real or imaginary component |
| --- | ---: |
| Complex impulse (3,−2) at index 17 | 0.00000048 |
| Constant (2,−3) | 0.00000477 |
| Positive complex tone at bin 17 | 0.00000347 |
| Deterministic mixed complex sequence | 0.00002204 |

Every one of the **220 components** of each vector is compared. The constant case produces DC **(220,−330)**, with small nonzero rounding residuals in other bins. The tone peaks at bin **17**, not 93. Replacing only the output scatter with a sequential copy moves the peak to **bin 57**, a negative control for the order. The table gives errors on these examples, not a universal bound or measurements of audio output.

The [checker](../analysis/verify_cp6_r110_joined_transform.py) verifies the pinned image and the complete output scatter. It does not execute firmware. No byte annotations or code roots are added.

```sh
python3 -B analysis/verify_cp6_r110_joined_transform.py unpacked.bin
```
