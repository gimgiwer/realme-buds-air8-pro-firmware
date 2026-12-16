# Main XIP: paired capacitive wear gates and local handoff

English | [Русский](capsensor-wear-threshold-handoff.ru.md) · [Capacitive sensing](capsensor.md) · [Working differences](capsensor-wear-working-differences.md) · [Candidate persistence](capsensor-wear-persistence.md)

The normal wear worker in **1.1.0.90** has a paired high test and **separate** paired low test. The tests select internal branches; a different layer copies the candidate and suppresses repeated wear callbacks. This is a static trace of a selected path, not physical channel identification or evidence that a phone received an event.

See also: [Capacitive snapshot: sorted fields and readiness](capsensor-sample-snapshot.md).

## Which lane values are compared

The configuration pointer loaded at `0x0c10bebc` selects `0x2c21f4f0`. Its first four threshold words were [already typed](capsensor-state-init.md). On the ordinary entry to the decision block `0x0c10c4e4`, define **A** as the signed working value at frame offset `+0x2c` and **B** as the signed working value in `fp`. In the preceding normal [working-difference path](capsensor-wear-working-differences.md), these are the two adjusted results for software slot pairs (4,5) and (0,1), respectively, not a comparison of raw electrodes.

| Selected subtest | Condition using stock values | What that branch can do |
|---|---|---|
| Paired high | **A ≥ 5000 and B ≥ 3000** at `0x0c10c4e4..0x0c10c4f4` | With saved candidate not 23 and the local latch clear, enters the rising count path. Saved 23 instead reaches `0x0c10cd34`, which clears the fall byte and rechecks the low bounds. |
| Paired low | **A < 3800 and B < 2500** at `0x0c10c510..0x0c10c51c` | Clears the local latch. With saved candidate 23 it enters the independent fall count path; otherwise it clears the rise byte on this path. |
| Low not met after high misses | Either A ≥ 3800 or B ≥ 2500 | Uses a reference-difference branch instead of directly taking the low pair's counter action. This is not a guaranteed retained-candidate band. |

The high and low comparisons have different equality rules. For example, (5000,3000) reaches the high path and (5000,2999) does not. For a saved candidate 23 on the second route, (3799,2499) meets the low gate, but (3800,2499) and (3799,2500) do not. In the **same invocation** from the high branch, both stock high bounds are greater than their low counterparts: the low recheck at `0x0c10cd36..0x0c10cd46` cannot pass on that incoming high branch merely because the saved code is 23.

There is also a separate tracker selector at `0x20102ad4`. Value 1 enters `0x0c10ca00`, which rejoins `0x0c10c4e4` if its tracking word is not 1. When both select the tracker branch, it increments its own count; a nonzero local latch takes the earlier [history comparison](capsensor-wear-history-stability.md), while a clear latch takes the selected candidate-24 write at `0x0c10ca38` and clears tracking state. The paired test is not a universal prerequisite for every candidate.

## Single retry and two caches

The thread calls the local acquisition helper at `0x0c10b7ba`. If it returns 1, the thread requests **11 RTOS ticks** at `0x0c10b830..0x0c10b832` and calls it **once more** at `0x0c10b838`. In both routes only the saved result 3 reaches the usual classifiers; a second 1 does not start another retry in that iteration. The fixed gate `0x0c082a90` returns 1 in this image. Under that gate the gesture pass precedes the wear pass, regardless of whether the gesture pass calls the callback. These are local eligibility and scheduling requests, not measured sensor latency.

The normal wear worker copies two words from its candidate record at `0x0c10c580..0x0c10c586`. The thread passes its result buffer at stack offset `+0x14` and reads the **candidate byte at result +4** from stack offset `+0x18` after the call. Startup at `0x0c0fd814` reaches the registrar call at `0x0c0feda4`, passing odd Thumb pointer `0x0c0fec99`. The registrar at `0x0c10b8ac` stores a nonzero argument in `0x20102100`; a zero argument does not clear the slot. The thread uses that same callback word for both classifiers.

- **Wear:** `0x0c10b7ea..0x0c10b7fe` ignores code zero without changing its cache at `0x20102909`. It also ignores a code equal to that cache. For a different nonzero code it updates the cache **before testing whether the callback word is null**. Therefore the cache is not proof of callback delivery.
- **Gesture:** `0x0c10b862..0x0c10b87e` always writes its own cache at `0x20102908`, even for zero. It checks for nonzero code and a present callback, but does not compare the code with the previous gesture value on this path. It then continues to the wear pass.

```text
# At the wear handoff, after the selected classifier returned.
code = result_byte_at_offset_4
if code != 0 and code != last_wear:
    callback = callback_slot
    last_wear = code
    if callback != 0:
        callback(code)
```

As a synthetic cache sequence, starting with cached 23, a zero result does not change it. A result of 24 changes it to 24 even in the null-callback branch. Another 24 is then suppressed; a different nonzero result can take the call branch if the callback is available. The example verifies the local policy and does not imply the stock startup intentionally leaves the callback slot null.

## Checked file spans

**36 bytes** in six half-open ranges: startup callback pointer `[0x0e6db8,0x0e6dbc)`, thread cache and input/callback pointers `[0x0f389c,0x0f38ac)`, registrar slot pointer `[0x0f38c0,0x0f38c4)`, threshold-config pointer `[0x0f41a0,0x0f41a4)`, tracker selector pointer `[0x0f4768,0x0f476c)` and tracker candidate pointer `[0x0f4aa0,0x0f4aa4)`. No new code roots are claimed.

The [offline checker](../analysis/verify_capsensor_wear_threshold_handoff.py) checks the pinned image and direct branch/registration instructions, paired equality examples, single-retry selection and cache updates without executing firmware.
