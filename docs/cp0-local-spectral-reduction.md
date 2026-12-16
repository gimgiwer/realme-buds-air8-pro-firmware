# CP slot 0: ANF score means and residual restore

English | [Русский](cp0-local-spectral-reduction.ru.md) · [Complex subtraction](cp0-voice-analysis-arithmetic.md) · [Byte-copy shim](ram1-utilities.md)

The local ANF worker at `0x00204b2c` consumes two normalized score arrays. The one reached through context +0x60 has 36 floats and supplies the two means used to decide whether to overwrite the calculated residual with the original target spectrum. The array at +0x6c supplies a separate state decision.

See also: [CP0 spectral statistics and reset gate](cp0-spectral-normalization.md).

## Residual decisions

The helper at `0x0020819c` adds one binary32 value at a time in index order, starting at positive zero. It converts the signed endpoint difference to binary32 and divides by it. This is the arithmetic mean of already-computed scores, not an RMS or a mean of the complex residual. The callers shown here always pass increasing bounds.

For finite values, and with `n >= 20`, the residual tail is equivalent to the following model. `n` is the first context word, and each target and output bin is an eight-byte pair of floats. The restore threshold is the float at offset +8 in the parameter block reached through context +0x50. The first copy path reloads that threshold before joining the second test.

```c
float mean(const float *score, int begin, int end) {
    float sum = 0.0f;
    for (int i = begin; i < end; ++i)
        sum += score[i];
    return sum / (float)(end - begin);
}

float lower = mean(residual_score, 4, 20);
float upper = mean(residual_score, 20, 36);
if (config->restore_threshold > lower)
    copy_bytes(out, target, 8 * 20);
if (upper < config->restore_threshold)
    copy_bytes(out + 20, target + 20, 8 * (n - 20));
```

The first mean uses bins [4,20), but the first copy covers [0,20). The second mean uses [20,36), but its copy goes from 20 to `n`. The two decisions are independent and equality skips each copy. The copy calls pass destination, source and byte count to the known RAM1 copy shim; this does not establish copy behavior for overlapping buffers.

For synthetic scores all equal to 1 and a synthetic threshold of 1, neither copy runs. Setting score 19 to 0 and score 20 to 2 gives means 15/16 and 17/16 and runs only the first copy. Swapping the two boundary scores runs only the second; setting both to 0 runs both. These examples test the index split and comparison, not the response of the earbuds.

## Separate state mean

The earlier `0x00204c6e` call reduces [1,33) from context +0x6c after the 33-score update, so it leaves out index 0. The value survives in s20. In a separate state branch, `0x00205054` compares it with the literal `0x3f6b851f` (about 0.92); for finite values, at or below that value branches to `0x00205260`. This threshold is not the parameter used for the two output copies. The state meaning, frequency in hertz and observed audio behavior are outside this reconstruction.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x00204d92..0x00204d98`, `0x00204de8..0x00204dec` | Score update for 36 rows and stores of both calculated residual components. |
| `0x00204dfa..0x00204e0e` | Both residual score windows use one array and exactly 16 elements each. |
| `0x00204e12..0x00204e24` → `0x00205142..0x00205152` | The threshold must exceed the first mean; the copy uses 160 bytes and rejoins the second comparison after reloading the threshold. |
| `0x00204e28..0x00204e4a` | The second comparison skips the copy when the finite mean is at or above its threshold. The copy starts at byte 160 and uses 8 × (n−20) bytes. |
| `0x00204c5e..0x00204c76`, `0x00205050..0x0020505c` | Separate 33-score array, one 32-element mean, and a distinct state comparison. |
| `0x0020819c..0x002081c6` | Half-open range, sequential additions and division by its length. |

## Float literals

The unpacked ranges `[0x021fac, 0x021fb0)` and `[0x0252f0, 0x0252f4)` contain the state comparison value loaded by `0x00205050` and the initial positive zero loaded by `0x002081a4`. These add eight typed bytes without adding walker roots. Reproduce with `python3 analysis/verify_cp0_local_spectral_reduction.py unpacked.bin` (Capstone 5). The verifier only reads the pinned image.
