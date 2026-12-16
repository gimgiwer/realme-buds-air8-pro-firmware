# CP0 ANF: decision streaks and transfer refresh

English | [Русский](cp0-anf-decision-streaks.ru.md) · [Upstream comparisons](cp0-anf-level-comparison.md) · [Score mean](cp0-local-spectral-reduction.md) · [Distinct divergence reset](cp0-spectral-normalization.md)

After the paired comparisons, stock **1.1.0.90** slot 0 counts two different qualifying streaks. They share an unsigned count limit but write different state. This is the finite local ANF path, not a physical state label, an elapsed time or the separate divergence-counter reset.

See also: [CP0 startup averaging and rounding](cp0-anf-startup-average.md).

## Factor seeds

Before the comparison stage, `0x00204ca4..0x00204cfc` prepares two source factors in C+`0x40` and C+`0x44`. For finite inputs with positive denominators, the values are an upper cap of 10 on `b32(C[+0x78] / b32(C[+0x70] + eps))` and `b32(C[+0x7c] / b32(C[+0x74] + eps))`, respectively. `b32` rounds one operation to binary32 and **eps** is the exact word `0x322bcc77` (about 1e-8). The cap is not a two-sided clamp. Both later transitions copy the seed factors into C+`0x48` and C+`0x4c`.

## Streaks, then the transfer branch

Let **D** be the provisional `0` or `1` already in C+`0x14`, **R** the strict RMS comparison and **M** the strict mean comparison from the preceding stage. **S** is the separate 33-score bank mean on [1,33), held in s20. The limit **L** is read as a word from the parameter base at +`0x20` by `0x00204ea6`. **A**, **B** and **E** name C+`0x18`, C+`0x1c` and C+`0x10`, respectively. The previous stage has cleared E before this block.

```text
if D == 1 and S > f32word(0x3f6b851f):
    next = u32(A + 1)
    if next > L:
        C[+0x30] = C[+0x38] = C[+0x28] = C[+0x70]
        C[+0x34] = C[+0x3c] = C[+0x2c] = C[+0x74]
        D, A, C[+0x0c] = 0, 0, 0
        C[+0x48], C[+0x4c] = C[+0x40], C[+0x44]
        E = 1
    else:
        A = next
else if not R and M and S < 0.25:
    next = u32(B + 1)
    if next > L:
        C[+0x48], C[+0x4c] = C[+0x40], C[+0x44]
        D, B = 0, 0
        E = 2
    else:
        B = next
else:
    A, B = 0, 0

if D == 0:
    refresh_transfer_history_and_scores()
continue_with_residual()
```

In this state sketch the counted words and comparisons to L are unsigned. The `E=1` branch also copies the two local level values into three state words each and clears A and C+`0x0c`, but leaves B alone. The `E=2` branch restores the same factor pair and clears B, leaving A and C+`0x0c` untouched. Both branches clear D and join at the E store. These are local writes, not a claim about how a later consumer interprets the event.

A visit at S exactly `0x3f6b851f` does not take the high-score branch, and S exactly 0.25 does not qualify for the second count. **New count = L** stores the increment without transitioning; the strict excess does transition. The two transition paths join before a diagnostic call, after which `0x00205096` reloads D. The non-transition paths branch according to the incoming D without performing that transition. The observed refresh entry at `0x00204d78` updates the transfer history, estimates coefficients and scores 36 rows; `0x00204d9c` skips those steps and joins at residual processing. It does not skip residual processing itself.

For a finite host example, set **L=3** and start A=B=2. With D=1 and S=1 the next count is A=3 and there is no event or refresh. Repeating that input takes the first transition: A becomes 0, B stays 2, E=1 and refresh is selected. Starting again at A=B=2 with D=0, R false, M true and S=0.125 instead stores B=3 with E=0 and selects refresh; repeating selects E=2, B=0 and A remains 2. A score of 0.25 in that last branch clears both counts without setting an event. Neither example corresponds to a device measurement.

| Stock witness | Evidence |
| --- | --- |
| `0x00204ca4..0x00204cfc` | Additive denominator epsilon, two divides, upper-cap selection and factor seed stores. |
| `0x0020504c..0x0020509e`, `0x00205294..0x00205296` | High score and A limit, transition-1 stores, and paths with or without transfer refresh. |
| `0x002051d2..0x00205204`, `0x00205260..0x00205292`, `0x002052bc..0x002052cc` | Repeated alternate gate, B limit, both counter clears when the gate fails, and transition-2 stores. |

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x021f98,0x021f9c)` | Factor-denominator epsilon, `0x322bcc77`, read at `0x00204ca4`. |
| `[0x0223f8,0x0223fc)` | Diagnostic pointer `0x2001e030`, loaded at `0x0020508a`; maps to the already classified target at `0x04feb0`. |

This adds **8 typed bytes** without adding walker roots. The [read-only checker](../analysis/verify_cp0_anf_decision_streaks.py) pins the stock image and witnesses the comparisons, stores and finite host examples.

```sh
python3 analysis/verify_cp0_anf_decision_streaks.py unpacked.bin
```
