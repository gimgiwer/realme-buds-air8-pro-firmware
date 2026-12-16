# Main XIP: capacitive wear medians and deviation gate

English | [Русский](capsensor-wear-median-stability.ru.md) · [Working differences](capsensor-wear-working-differences.md) · [Six-position comparison](capsensor-wear-history-stability.md) · [Wear mode](case-and-wear-transition.md)

The normal wear worker in **1.1.0.90** can sort five recent short means per lane, feed those medians into two longer histories, then calculate a **21-position median** and a separate **21-position mean absolute deviation**. The deviation uses the arithmetic **mean**, not the median, as its reference. One local baseline update uses this deviation as a strict gate. These are digital filters and stored values, not physical channels, calibrated measurements or reported wear events.

See also: [Wear candidates and their separate persistence counters](capsensor-wear-persistence.md).

## From short means to the two 21-word histories

The short means from the [preceding worker](capsensor-wear-working-differences.md) enter the five-word arrays at `0x2010298c` and `0x201029a0`. The shifting stores at `0x0c10c14a..0x0c10c17a` prepend the current value and retain four older values. For the recomputing route studied here, the code checks the shifted oldest entry of the first five-word array at `0x0c10c180` and takes the sort path when it is nonzero. This is a gate on that word, not a proof of how many visits always precede the calculation.

The first sort at `0x0c10c186..0x0c10c22e` and second at `0x0c10c230..0x0c10c26c` work on scratch copies. Signed adjacent comparisons swap only when the earlier word is greater; the selected word is **index 2** of five sorted words. These two medians are stored separately at `0x2010290c` and `0x20102910`. The block at `0x0c10c26e..0x0c10c290` shifts **20** previous values in each long history and inserts the new median at index 0. The long histories start at `0x20102a04` and `0x20102a58`; they are not the separate 40-word stability histories. The same recomputing route tests the resulting oldest word of the first long history at `0x0c10c288..0x0c10c294` before entering the longer calculation.

## Mean, deviation and median are separate quantities

For each of those two 21-word histories, the loop at `0x0c10c2aa..0x0c10c2e2` sums all 21 signed words, then divides the signed sum by 21 **toward zero**. At `0x0c10c2f0..0x0c10c32c` it takes each absolute difference from that integer mean, sums all 21 magnitudes and again divides by 21. Both quotients use the signed multiply constant `0x30c30c31`: take the signed high word, shift it right by two and subtract the original input's sign word. This is exact division toward zero for signed 32-bit operands; the simple reconstruction below assumes the sums and differences themselves do not overflow.

The adjacent sort loops at `0x0c10c33c..0x0c10c366` and `0x0c10c37a..0x0c10c3a6` sort the two 21-word copies in ascending signed order and select **index 10** (scratch offset 40). They update the same two median destinations used earlier in the visit. Neither sort rearranges the chronological history; neither replaces the arithmetic mean in the deviation calculation.

```text
push_front(H5, current_short_mean, keep=5)
short_median = signed_sort_copy(H5)[2]
push_front(H21, short_median, keep=21)
mean = trunc_toward_zero(sum(H21) / 21)
deviation = trunc_toward_zero(sum(abs(x - mean) for x in H21) / 21)
long_median = signed_sort_copy(H21)[10]
```

For example, the synthetic history consisting of −2000, nineteen 200s and 8000 has integer mean **466**, deviation **716** and median **200**. Substituting its median for its mean would change the deviation. These are software integer values, not a simulation of wearing the bud.

## Where the strict threshold applies

The lower-update branch checks the old reference against the long median first. When the old reference is **greater** and the arming byte at `0x20102ade` is nonzero, the two checks at `0x0c10c3c2..0x0c10c3c8` and `0x0c10c3fe..0x0c10c404` admit only deviation **strictly below** their own signed halfword. Those fields are at configuration offsets `0x38` and `0x3a` and are both 200 in the stock image. The accepted update uses a separate binary32 product of the median and `0x3eb33333` (about 0.35), fuses the old reference times `0x3f266666` (about 0.65) into it, truncates to a signed integer and writes the corresponding word of `0x20102ab0`. It is not the earlier primary/complement 0.02/0.98 filter.

For the reached **unarmed** lower branch, `0x0c10cc44` uses that same weight pair for the first lane without this deviation test; the second lane still compares its old reference with its median before joining its update at `0x0c10c406`. The **old ≤ median** branch is separate. This report does not apply the 200 threshold to every reference change.

Eleven 100s and ten 500s give mean 290, deviation 199 and median 100. With old reference 300, the illustrated armed lower update passes and writes 230. Replacing the ten 500s with ten 502s gives mean 291, deviation 200 and the same median 100; equality now skips this update. Both are offline examples of the local arithmetic.

## Checked file spans

**80 bytes** in six half-open ranges: short history pointers `[0x0f41f0,0x0f41f8)`; long median and deviation operands `[0x0f4454,0x0f4488)` and `[0x0f448c,0x0f4490)`; unarmed reference pointer and weights `[0x0f4dc0,0x0f4dc4)` and `[0x0f4df8,0x0f4e00)`; and the two signed limit fields `[0x207528,0x20752c)`. All are independently consumed; neighboring data and instructions are not included. No new code roots are claimed.

The [offline checker](../analysis/verify_capsensor_wear_median_stability.py) checks the pinned image, exact source words, sort/shift witnesses, signed division and finite arithmetic examples without executing firmware.
