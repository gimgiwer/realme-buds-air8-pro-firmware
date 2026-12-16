# Main XIP: capacitive wear candidate persistence

English | [Русский](capsensor-wear-persistence.ru.md) · [Capacitive sensing](capsensor.md) · [Wear history stability](capsensor-wear-history-stability.md) · [Working differences](capsensor-wear-working-differences.md) · [Case and wear mode](case-and-wear-transition.md)

The normal wear worker in **1.1.0.90** does not use a single delay to change candidate 23 or 24. It uses separate runs of qualifying comparisons, a second pair of settling counters, and branches that can replace the working references. These are counts of selected software visits. Changing a working candidate is not the same as delivering a callback.

See also: [Wear thresholds, retry and callback delivery](capsensor-wear-threshold-handoff.md).

## Three candidate-related counters

| Counter | Threshold source | What is compared and written |
|---|---|---|
| Rise byte `0x201029c1` | `+0x19`, stock 11 | At `0x0c10cca0..0x0c10ccbe`, first increment the byte, then compare. At 11, a zero selector takes the immediate candidate-23 path at `0x0c10ccc6`, which clears the count. A nonzero selector calls the [history test](capsensor-wear-history-stability.md) instead; reaching 11 there does not alone write 23. |
| Fall byte `0x201029c0` | `+0x1a`, stock 12 | At `0x0c10ccec..0x0c10ccfa`, the distinct byte is incremented and compared. At 12, `0x0c10cd08..0x0c10cd14` clears the fall byte, the rise byte and a separate auxiliary word, then writes candidate 24. |
| Low-magnitude word `0x20102f74` | `+0x14` = 5500, `+0x18` = 12 | At `0x0c10c9c6..0x0c10c9ea`, increment only for `abs(A+B) < 5500`. Otherwise the join from `0x0c10cc3e` writes zero instead of incrementing. At incremented count 12, `0x0c10c9f6..0x0c10c9fc` clears that count, a separate local flag and the auxiliary word before writing 24. |

The rise and fall paths are selected by preceding comparisons and flags, not by comparing these counters on every worker call. In particular, the local branch at `0x0c10c4f6..0x0c10c506` separates already-saved candidate 23 from the selected rising route, and the zero-window path at `0x0c10c57a` allows the low-magnitude check when its selected candidate is 23. None of the three counter writes establishes elapsed device time or callback delivery.

## Reference-drop tracking and settling are distinct

The two reference-drop operands use word 16 of their respective extended working histories, subtract the corresponding current working value and compare that signed difference with a separate 200,000 field (`+0x20` or `+0x24`). In the selected tracking paths, only **greater than**, not equality, is qualifying. The two word counters at `0x20102dc8` and `0x20102dd4` use the separate source byte `+0x1a`, also used by the fall byte, but are **not that byte**. At `0x0c10cbc4..0x0c10cbd2` and `0x0c10c994..0x0c10c9a6` the counters increment before testing the limit. The `≤200000` paths at `0x0c10c544` and `0x0c10c5c0` clear their respective counters. Reaching the limit can change the shared tracking flag/count or the smaller-window state; it is not necessarily a change of candidate. For example, the first drop path at `0x0c10cbea..0x0c10cbec` sets the tracking flag and resets the settling count before branching on the other-lane comparison, rather than storing 24 there.

The settling word `0x20102dd0` is incremented then checked against **10** at `0x0c10c5c8..0x0c10c5d4` and `0x0c10cebc..0x0c10cec4`. Its expire branch is **greater than 10**, so old 9 stays at the limit after increment; old 10 reaches 11 and crosses it. A separate, flag-gated window word `0x20102ddc` uses **greater than 9** at `0x0c10c56a..0x0c10c578`. Its expire branch clears the separate window byte `0x20102dd8` rather than clearing the window word at that instruction. These are different windows, not two descriptions of the same timer.

Some paths join the replacement block at `0x0c10cb10..0x0c10cb36`. With the earlier branch gates satisfied, a short mean and its old reference are each converted to binary32; the code computes `fma32(old_reference, 0.5, rounded(short_mean*0.5))` for each of the two words, truncates each result to signed integer and writes the pair at `0x20102ab0`. It also clears the candidate's auxiliary and other state bytes and writes candidate 24. For example, old references (10, −7) and short means (30, 2) would be replaced by (20, −2) if this local branch is taken. Not all writes of candidate 24 run this replacement.

## Selected boundary examples

These are local arithmetic cases under the stated branch gates, not a reconstruction of every path through the classifier.

| Path | Old value and condition | Observed comparison result |
|---|---|---|
| Rise byte | 9, then a qualifying visit | New 10 remains below 11. |
| Rise byte | 10, qualifying visit and zero selector | New 11 reaches the limit, then the code writes 23 and clears the rise byte. |
| Fall byte | 11 on the selected fall branch | New 12 reaches the limit, then the code writes 24 and clears the fall byte. |
| Low-magnitude word | 11, combined magnitude 5499 | New 12 reaches the limit and the branch writes 24. |
| Low-magnitude word | 11, combined magnitude 5500 | Resets to zero without reaching 12 or writing 24 on that branch. |
| Drop word | 11, reference difference 200001 | New 12 reaches the tracking branch, not necessarily candidate 24. |
| Settling or window word | Settling old 10; window old 9 | After increment these are 11 and 10; each exceeds its own limit. |

## Checked file spans

**125 bytes** in eleven half-open spans: direct runtime-pointer words at `[0x0f4770,0x0f4778)`, `[0x0f477c,0x0f4798)`, `[0x0f4aa4,0x0f4abc)`, `[0x0f4dc4,0x0f4dd0)`, `[0x0f4ddc,0x0f4de0)`, `[0x0f4de4,0x0f4df8)`, `[0x0f4e0c,0x0f4e10)`, `[0x0f4f44,0x0f4f48)`, `[0x0f4f58,0x0f4f64)` and `[0x0f4f70,0x0f4f78)`, plus the exact rise count byte `[0x207509,0x20750a)`. The neighboring limit bytes were previously mapped.

The [offline checker](../analysis/verify_capsensor_wear_persistence.py) verifies the pinned image and source-field widths, direct loads, post-increment branch and reset instructions, and synthetic counter and reference examples. It does not execute firmware.
