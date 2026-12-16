# Main XIP: hearing-compensation gain and class policy

English | [Русский](xip-hearing-compensation-gain-policy.ru.md) · [Local input lookup](hearing-and-ear-scan.md) · [Five rows for playback EQ](hearing-compensation-playback-eq.md) · [Initialized tables](init-data-map.md)

The local gain builder in stock **1.1.0.90** converts six supplied signed values into five binary32 gains. It has a compiled reduction and cap that the unchanged stock lookup tables cannot trigger on the checked valid-input path. The resulting class is separate from the five gains and is not a physical or clinical classification. These are local software calculations, not a hearing assessment or a measured EQ response.

## Six inputs, five table reads

The caller copies signed bytes at a stride of three and makes two calls with count six at `0x0c08ad02` and `0x0c08ad0c`. Each call first compares the **original** six signed words with the first one (`0x0c093828..0x0c09383a`). It then maps the inputs in place by matching the twelve [established values](hearing-and-ear-scan.md#hc-why-the-diagnostic-range-is-misleading) from −55 through 17 to indices 0 through 11. Equality before mapping is what matters for the final equal-input override.

Call the mapped indices p,q,r,s,t,u. At `0x0c0938a2..0x0c0938bc` the routine reduces s,t to `m = (s+t)/2` with integer truncation and moves u forward. Since these are nonnegative indices, the combined index is the floor of their mean. The middle outputs read table B at q and r, then table C at m (`0x0c0938c4`, `0x0c0938da`, `0x0c093912..0x0c093924`). If the largest of **q,r,m** is strictly greater than 5, the two outside indices p,u are each halved with integer truncation. It then reads tables A and D at those resulting indices. An index of 5 alone does not halve the outside indices.

## Adjustment and class order

At `0x0c093908` the three middle gains are summed, and `0x0c0939ac..0x0c0939d6` adds the outside gains and divides by 5 with binary32 rounding. The largest of the five values, starting from zero, is tracked separately. The compiled condition in `0x0c0939f0..0x0c093a42` is precise: **subtract 2 from all five** if the mean is strictly above 6 **or** the maximum is at least 9. Next, any adjusted value strictly above 12 is capped at 12. There is no lower clamp in this step. The 48 stock initialized table words are all between 0.5 and 3, so respectively the mean and maximum stay at most 3 on these valid reads and neither adjustment activates with the unchanged stock tables.

```text
m = (s + t) // 2
if max(q,r,m) > 5:
    p, u = p // 2, u // 2
v = [A[p], B[q], B[r], C[m], D[u]]
total = +0.0
for k in (1, 2, 3, 0, 4):
    total = RN(total + v[k])
mean5 = RN(total / 5)
reduce = mean5 > 6 or max(0, *v) >= 9
v = [min(12, RN(x - 2) if reduce else x) for x in v]

if all_original_inputs_equal:
    return [1.5, 0, 0, 0, 2], 2

middle = RN(RN(RN(v[1] + v[2]) + v[3]) / 3)
class_index = first_max_index([v[0], middle, v[4]])  # ties choose the earlier index
return v, class_index
```

Unequal inputs are classified **after** the adjustment, by first gain, middle mean, then last gain. At `0x0c093a66..0x0c093a86` the update decisions are strict; for finite comparisons a tie between first and middle keeps class 0, and a tie with last never changes the earlier winner. The equal-input branch at `0x0c093ac8..0x0c093af0` instead overwrites the gains and chooses class 2. Both calls write the **same shared halfword** at `0x0c093a92`. The later side selection for five EQ records is a different operation and does not make the class two separate retained values.

## Synthetic examples

| Original six words | Five gains from unchanged stock tables or equal override | Class |
| --- | --- | ---: |
| [−55,−55,−55,−55,−49,−55] | [0.5,0.5,0.5,0.5,0.5] | 0 |
| [17,−19,−19,−25,−11,17] | [2,2,2,2,2.5] | 2 |
| [17,−11,−19,−19,−11,17] | [2,2.5,2,2,2] | 1 |
| [17,17,17,17,17,17] | [1.5,0,0,0,2] | 2 |

The first row has equal gains but **unequal original inputs**, so it does not take the equal-input override. The second and third rows straddle the strict middle-index boundary and use the exact combined index; the last takes the override. Separate synthetic checks supply gains directly to the adjustment formula: all 6s stay 6, all 7s become 5, and [9,3,3,3,3] becomes [7,1,1,1,1]. For [15,2,1,1,2], subtracting then capping gives [12,0,−1,−1,0]. These last gain vectors are not output candidates from the initialized stock tables.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x07bb20,0x07bb24)` | Positive zero used for gain accumulators and max initialization. |
| `[0x07bb2c,0x07bb30)` | Initialized table B pointer. |
| `[0x07bb34,0x07bb40)` | Table A pointer, table D pointer and shared class halfword pointer. |
| `[0x07bb4c,0x07bb50)` | Initialized table C pointer. |

The [checker](../analysis/verify_xip_hearing_compensation_gain_policy.py) pins the stock image, ordinary six-word callers, table-selection instructions, generic limits and class write, and verifies the finite examples. This adds 24 data bytes, reuses the four existing table spans, and adds no roots or firmware execution.

```sh
python3 -B analysis/verify_xip_hearing_compensation_gain_policy.py unpacked.bin
```
