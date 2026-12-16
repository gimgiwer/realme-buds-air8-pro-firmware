# Main XIP: capacitive wear working differences

English | [Русский](capsensor-wear-working-differences.ru.md) · [Capacitive sensing](capsensor.md) · [History stability](capsensor-wear-history-stability.md) · [Initializer map](init-data-map.md)

The normal wear worker in stock **1.1.0.90** builds two different pairs of values: **six-sample primary means minus two reference terms**, and **four-sample means of the raw lane differences**. These paths share software slots but use different arrays and order of operations. This is a static trace of the ordinary branch, not physical channel identity, calibrated readings or device timing.

See also: [Wear detection: short and long medians](capsensor-wear-median-stability.md).

## Inputs and countdown warm-up

The thread call at `0x0c10b7dc..0x0c10b7e6` passes 7 as both the slot-count argument and the stacked total record count. The quotient at `0x0c10bed2` is therefore 1 for this call. The load at `0x0c10bf1a` supplies **one word at offset 16** of each 36-byte input record, not a seven-sample mean. The working selector list `0x200cd9c8` receives the reordered flash bytes **[5, 1, 4, 0]** at setup `0x0c10bb70`. On the branch where `0x200cd9ac` is clear, the two primary/complement pairs are **(4,5)** and **(0,1)**. The raw differences written at `0x0c10bf84` and `0x0c10bf9a` are primary minus complement.

The initialized signed word `0x200cd9b0` is 7. While it is nonnegative, `0x0c10bfa0..0x0c10bfbc` uses that value as a descending index when storing the two **primary** words and adds the distinct **complement** words to the two sums at `0x2010296c`. If the index is still nonzero, the branch at `0x0c10c432` subtracts one and writes candidate zero before returning. At index zero, the code includes the final complement samples, divides both sums by 8 **toward zero** and writes −1 to the index at `0x0c10bfe8`. From the stock index, eight visits take this selected warm-up branch. The final index-zero visit already wrote the primary words to history before continuing into the next calculation, so the example below describes the **post-warm-up** branch, not the boundary visit.

## Post-warm-up: two calculations, two sets of histories

A negative warm-up index takes `0x0c10c5de` back into the reference update without accumulating another warm-up sum. The two primary histories used here start at `0x2010292c` and `0x2010294c`. For each lane, the reference update converts the current complement from **unsigned** word to binary32, separately multiplies it by the stored word `0x3ca3d70a` (about 0.02), then fuses the old **signed** reference converted to binary32 times `0x3f7ae148` (about 0.98) with that product. It truncates the result to signed integer at `0x0c10c00c` and `0x0c10c070`, storing the reference words at `0x2010296c` again. The order and signedness are not interchangeable.

The six-value input to each signed mean is the current primary plus the **five** stored primary words at offsets 0 through 16. The reciprocal word `0x2aaaaaab` is used in the signed high-word multiply and sign correction at `0x0c10c04c..0x0c10c052` and `0x0c10c0aa..0x0c10c0b0`. It implements division by 6 toward zero for the signed 32-bit sum. The means go to `0x20102924`. The two working results at `0x20102b24` subtract both the updated references and the separate working pair at `0x20102ab0` from those means. Only afterward does the primary-history shift insert the current primary words. The adjusted results are also prepended to the distinct long histories used by the [six-position stability helper](capsensor-wear-history-stability.md).

Separately, `0x0c10c110..0x0c10c14c` sums each current **raw difference** and its three preceding differences. The current differences have already been prepended in the raw histories starting at `0x20102c6c` and `0x20102d0c`. The loop reads the remaining three words starting at each base plus four bytes. It divides by 4 toward zero; the resulting words go to `0x20102ab8` and `0x20102ac0`. These short means are not formed by averaging the adjusted results or reusing the six-sample primary means.

```text
# One lane; ordinary post-warm-up branch without signed overflow.
raw = primary - complement
new_term = R(R(as_u32(complement)) * weight_002)
reference = trunc_i32(fma32(R(as_i32(reference_old)), weight_098, new_term))
primary_mean = trunc_signed((primary + sum(previous_primary[0:5])) / 6)
adjusted = primary_mean - reference - other_reference
raw_mean = trunc_signed((raw + sum(previous_raw[0:3])) / 4)
```

Here `R` rounds a separate operation to binary32, and `fma32` rounds the product plus addend once. With a synthetic primary 1600, complement 1100, five preceding primary words 1300, 1360, 1420, 1480, 1540, old reference 1000, other reference 100 and preceding raw differences 450, 400, 350, this yields **primary mean 1450, updated reference 1002, adjusted 348, raw mean 425**. The different means have different inputs even in the same visit.

## Combined magnitude is not a sum of magnitudes

On the separate low-level candidate branch at `0x0c10c9c6..0x0c10c9d8`, the code **adds** the two then-current working values and only then takes the magnitude. Its test is `abs(A+B) < 5500`, not `abs(A)+abs(B) < 5500`. For ordinary finite signed values without wrap, 20,000 and −21,000 therefore yield magnitude 1,000 in this check. The existing [candidate counter and transition](capsensor.md) still apply; the example is not an event or hardware reading.

## Checked file spans

**88 bytes** in five half-open ranges: normal input and reference operands `[0x0f41a4,0x0f41d8)`, short mean operands `[0x0f41e4,0x0f41f0)`, warm-up and signed division operands `[0x0f41fc,0x0f420c)`, plus the two post-warm-up pointer loads `[0x0f4798,0x0f479c)` and `[0x0f47cc,0x0f47d0)`. The adjacent long-history pointer pool belongs to the earlier stability report. No new code roots are claimed.

The [offline checker](../analysis/verify_capsensor_wear_working_differences.py) pins the image and checks the words, option and arithmetic instructions, startup index, finite arithmetic examples, and combined-magnitude distinction without executing firmware.
