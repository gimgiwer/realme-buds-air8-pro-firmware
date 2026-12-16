# CP8: adaptive signed group steps before smoothing

English | [Русский](cp8-group-step-recurrence.ru.md) · [Earlier smoothing detail](cp8-fixed-point-detail.md) · [Known step table](cp8-data-map.md)

Stock **1.1.0.90** CP8 builds a signed sequence from a local array, shifts it by a common adjustment, and only then smooths and clips the group parameters. Repeated and changed local values update the step-table index differently; the first sequence entry is also changed by the common adjustment. These are local calculations on synthetic supplied values, not the origin of the input array or limits on PCM amplitude.

## Running signed steps

The local call at `0x00204ce0` enters `0x002044f8`. For the checked ordinary array path let N be the group count from the context at +`0x14`, j the supplied initial table index, and s the N−1 values already available to this worker. The initial accumulated value x[0] is zero. The first value uses the supplied index unchanged; only later values compare with their previous value.

```text
x[0] = 0
repeat = 1
for i = 0..N-2:
    if i != 0:
        if s[i] == s[i-1]:
            repeat += 1
            j = min(63, j+repeat)
        else:
            j = max(0, (3*j+2) >> 2)
            repeat = 1
    x[i+1] = s32(x[i] + (step[j] if s[i] == 0 else -step[j]))
```

The repeat branch is `0x002045f2..0x002045fe`: the first repeat advances by **two**, not one. When the value changes, `0x0020454a..0x0020455a` computes the rounded three-quarter index and resets the counter before using the next step. The signed application is at `0x0020452e..0x0020453e` or `0x0020455e..0x0020456c`. `s32` interprets the low word as signed. Both paths use the same 64-word table `[0x05a768,0x05a868)`; its addressed entries are positive and range from 6 to 4,096.

## Common adjustment followed by the existing smoother

The worker sums the N−1 noninitial accumulated values (`0x0020457e..0x00204588`) then uses the signed multiplier K from context +`0x04`. It extracts bits 31 through 62 of the signed 64-bit product at `0x00204590..0x00204596`. Written as signed operations, this gives:

```text
S = s32(sum(x[1:N]))
Q = s32((s32(-S) * s32(K)) >> 31)  # signed arithmetic shift
x[0] = Q
for i = 1..N-1:
    x[i] = s32(x[i] + Q)
```

The first word is replaced at `0x0020459a`, then the remaining additions happen at `0x0020459c..0x002045aa`. The [existing smoother](cp8-fixed-point-detail.md) at `0x0020922c` sees that adjusted first word. Its interior divides `2 + four-term sum` by an arithmetic shift, its penultimate output uses the signed three-term multiplier and its last output copies the adjusted penultimate input. The caller clips the resulting signed group values to [−2,560, 1,024].

## Synthetic examples

For the example N=7, initial j=60, K=`0x10000000` and values [0,0,0,1,1,0], the exact steps are:

| Local value | Table index | Repeat count | Added step | New accumulated value |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 60 | 1 | 3,386 | 3,386 |
| 0 | 62 | 2 | 3,840 | 7,226 |
| 0 | 63 | 3 | 4,096 | 11,322 |
| 1 | 47 | 1 | −1,453 | 9,869 |
| 1 | 49 | 2 | −1,677 | 8,192 |
| 0 | 37 | 1 | 717 | 8,909 |

The sum is 48,904 and Q is −6,113. The unclipped smoother result is [−6113,−629,1838,3039,3460,2876,2079], so only the second output keeps its value after clipping. In a second fixture using the same multiplier, initial j=2 and [1,1,1,0,1,0] give [50,7,−9,−28,−33,−27,−46]. The interior numerator −34 becomes −9, not −8. With initial j=0 and alternating [0,1,0,1,0,1], the adjustment floors −18/8 to −3, not −2.

The [checker](../analysis/verify_cp8_group_step_recurrence.py) checks the pinned image and exact local instruction and table witnesses. The step, clamp and smoothing literals were already typed. This adds neither data annotations nor walker roots.

```sh
python3 -B analysis/verify_cp8_group_step_recurrence.py unpacked.bin
```
