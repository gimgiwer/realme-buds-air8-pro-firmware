# Main XIP: capacitive wear history stability

English | [Русский](capsensor-wear-history-stability.ru.md) · [Capacitive sensing](capsensor.md) · [Case and wear mode](case-and-wear-transition.md) · [Flash defaults](capsensor-state-init.md)

Two ordinary calls in the **1.1.0.90** wear worker compare the same **six newest positions** from each of two histories. The helper calculates two difference scores, then returns an internal class **0, 1 or 2**. The calling branches can use class 2 to write wear candidate 23, but one branch has a separate count fallback. None of these classes is a gesture code, a physical threshold measurement or a callback delivery.

## Forty retained positions, six examined

The history arrays start at `0x20102b2c` and `0x20102bcc`. At `0x0c10c0f0..0x0c10c102` the loop shifts **39 prior words** one position toward the tail of each array. Next `0x0c10c108` and `0x0c10c10c` prepend the new working values. This retains **40** words in each history. Both calls at `0x0c10cd66` and `0x0c10ce92` pass those two starts, count **6** and the same signed halfword at configuration offset `0x2a` (file `0x20751a`), converted to binary32. Its stored value is **200**. The helper `0x0c10bb88` does not average all 40 values.

## First score, re-centering and second score

1. **First score.** At `0x0c10bb98..0x0c10bc02` the helper converts the signed words separately to binary32. Using the first word of each history as its reference, it takes absolute binary32 differences for indices 1 through 5, adds A then B for each index, divides the sum by 5 and multiplies by 0.5. This is mean absolute deviation **from the first value**, not variance or mean absolute deviation from a computed mean.
2. **Select the second reference.** At `0x0c10bc06..0x0c10bc92` the four extremum values start at float32 +1000 (minimum) or −1000 (maximum) and their indices start at −1. Strict comparisons retain the earliest index on a tie after a replacement; equality to a seed does not mark a slot. The six-position branch at `0x0c10bcca` prefers the tracked maximum at index 2 or 3 for A, then the tracked minimum at index 2 or 3, otherwise index 0. B uses the same priority order via `0x0c10bd76..0x0c10bd80`. The two histories do not have to choose the same index.
3. **Second score.** For a selected center (index 2 or 3), each of the **six** magnitudes contributes through fused multiply-add with binary32 weight `0x3f99999a` (about 1.2). For index 0, the **five** non-first magnitudes are added without a weight. The code finishes A before B. This time it subtracts the signed words **before** conversion: it converts the signed difference to binary64, takes the magnitude by clearing its sign, and narrows to binary32 through the checked [conversion veneers](capsensor-baseline-math.md). It again divides the combined sum by 5 and multiplies by 0.5, even when both references came from the center. The non-center and center examples below use finite differences without integer wrap.

For ordinary finite inputs, `0x0c10bc9c..0x0c10bcb2` returns **0** when the first score is at or above the threshold, **1** when only the first is strictly below it, and **2** when both scores are strictly below it. A small second score does not override a failed first comparison.

```text
first_sum = 0
for i in 1..5:
    first_sum = R(first_sum + abs(R(R(A[i]) - R(A[0]))))
    first_sum = R(first_sum + abs(R(R(B[i]) - R(B[0]))))
first = R(R(first_sum / 5) * 0.5)

second_sum = 0
for H in [A, B]:
    j = center_max_else_center_min_else_zero(H)
    for i in (0..5 if j else 1..5):
        d = R(abs(signed_word_difference(H[i], H[j])))
        second_sum = fma32(d, center_weight, second_sum) if j else R(second_sum + d)
second = R(R(second_sum / 5) * 0.5)
return 0 if first >= limit else (2 if second < limit else 1)
```

Here `R` is separate binary32 rounding. The following synthetic histories test the arithmetic only; Z means six zeros.

| A | B | First | Second | Class at 200 |
|---|---|---:|---:|---:|
| [0,400,400,400,400,400] | Z | 200 | 200 | 0 |
| [0,0,250,0,0,0] | [0,100,100,100,100,100] | 75 | 200 | 1 |
| [0,0,30,0,0,0] | Z | 3 | 18 | 2 |

## Two caller decisions

The first route increments a separate word at `0x20102ad0` before the call (`0x0c10ca14..0x0c10ca20`). In this route class 2 goes directly to `0x0c10cd7a`; class 0 or 1 still reaches that join when the **incremented** count is at least the byte read at `0x0c10cd70` (file `0x207518`, value **50**). The join clears its count and writes candidate 23 at `0x0c10cd88`. This is a separate fallback count, not the six-position history length and not a delay measured in milliseconds.

The second route compares exactly with 2 at `0x0c10ce96..0x0c10ce9c`. Its success branch writes candidate 23 at `0x0c10cf12`. Its other branch clears the separate count and primes tracking state at `0x0c10cea0..0x0c10ceae`, rather than applying the same count fallback at that call. Both callers can update a working candidate; neither alone establishes what the callback reports.

## Checked file spans

**85 bytes** in ten half-open ranges: four numeric words `[0x0f3ea4,0x0f3eb4)`; history shift pointers `[0x0f41d8,0x0f41e4)`; the first tracking pointer pool `[0x0f4abc,0x0f4ac8)`; caller config, input and output pointers `[0x0f4dd0,0x0f4dd4)`, `[0x0f4de0,0x0f4de4)`, `[0x0f4e04,0x0f4e0c)`, `[0x0f4f3c,0x0f4f44)`, `[0x0f4f48,0x0f4f58)`, `[0x0f4f6c,0x0f4f70)`; and the one-byte fallback limit `[0x207518,0x207519)`. The neighboring byte is not inferred as part of that limit.

The [offline checker](../analysis/verify_capsensor_wear_history_stability.py) checks the pinned image, direct loads, branch witnesses, exact finite binary32 fixtures and fallback boundary. It does not execute firmware.
