# CP0 ANF: startup running average and phase boundary

English | [Русский](cp0-anf-startup-average.ru.md) · [Factor seeds and later streaks](cp0-anf-decision-streaks.md) · [Adaptive phase](cp0-anf-dual-level-adaptation.md)

Stock **1.1.0.90** slot 0 uses a separate running-average path before the [paired adaptive comparisons](cp0-anf-level-comparison.md). Four local scalar blends share the same count-derived retention. The path uses counts of visits, not physical time, and the checked code alone does not establish a default limit or an observed startup duration.

## Count and phase boundary

After the 33-score bank mean, `0x00204c72..0x00204c7c` tests the existing context word C+`0x08`. When it is zero, the code clears the four later counters at C+`0x18`, C+`0x1c`, C+`0x20`, C+`0x24`, clears C+`0x10`, zeros six tracker words, and sets the two level factors at C+`0x48` and C+`0x4c` to binary32 one. It prepares the two count words for storage as 1. Otherwise `0x002050a0..0x002050a6` increments the current C+`0x08` and C+`0x0c` independently.

The common path stores both words at `0x00204cc6`. **N** is the new C+`0x08`, not the separate C+`0x0c` word. The seed factors are prepared and written on either path. Then `0x00204cf6` and `0x00204d00` compare N with the word **P** at +`0x0c` of the parameter block reached through C+`0x50`. For ordinary positive counts, **N < P** uses the startup average; **N >= P**, including equality, branches to the adaptive calculation. This is an unsigned comparison, and P is not the later streak limit.

## Four blends in binary32

In the startup branch `0x00204d04..0x00204d6e`, the code clears C+`0x14` and updates the six tracker words and the two level factors. It derives the feed by subtracting the rounded retention from 1, not by using the reciprocal directly:

```text
q = b32(1.0 / b32(unsigned(N)))
a = b32(1.0 - q)
w = b32(1.0 - a)
blend(old,new) = FMA32(a,old,b32(new*w))

C[+0x30] = C[+0x38] = C[+0x28] = blend(C[+0x30],C[+0x70])
C[+0x34] = C[+0x3c] = C[+0x2c] = blend(C[+0x34],C[+0x74])
C[+0x48] = blend(C[+0x48],C[+0x40])
C[+0x4c] = blend(C[+0x4c],C[+0x44])
```

`b32` rounds one operation to binary32, and `FMA32` rounds a multiply-plus-add once. The tracker blends read their previous values specifically from C+`0x30` and C+`0x34` before writing all three copies of each. The level factor blends use the freshly computed seed factors at C+`0x40`/C+`0x44`, not the raw tracker observations. At N=1, on the finite startup path, retention is zero, so the initialized level value of one is replaced by the corresponding current seed; the tracker replicas get the current observations.

For a finite host example with **N=3**, q, a and w are **`0x3eaaaaab`**, **`0x3f2aaaaa`** and **`0x3eaaaaac`**. With old **0.25** and new **0.75**, the stored arithmetic gives **`0x3ed55556`**, while substituting q directly for w gives **`0x3ed55555`**. This difference of one binary32 step checks the rounded weight order, not device behavior. A synthetic P of 4 allows the N=3 blend; P of 3 does not.

| Stock witness | Evidence |
| --- | --- |
| `0x00204c72..0x00204ca2`, `0x002050a0..0x002050a6` | Zero-entry initialization versus independent increments. |
| `0x00204cb8..0x00204d00` | Store the count pair, prepare seed factors, and make the unsigned phase comparison. |
| `0x00204d04..0x00204d32` | Convert N, divide, clear C+`0x14`, and derive both rounded weights. |
| `0x00204d32..0x00204d6e` | Four input products, four fused operations, and independent stores to the trackers and factors. |

These instructions are already in the static code walk. No new data spans or walker roots are claimed. The [read-only checker](../analysis/verify_cp0_anf_startup_average.py) pins the stock image and witnesses the finite examples.

```sh
python3 analysis/verify_cp0_anf_startup_average.py unpacked.bin
```
