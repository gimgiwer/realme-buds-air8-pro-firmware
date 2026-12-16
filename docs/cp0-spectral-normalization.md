# CP slot 0: ANF score histories and divergence reset

English | [Русский](cp0-spectral-normalization.ru.md) · [Raw score arithmetic](cp0-voice-analysis-arithmetic.md) · [Score means and restore gates](cp0-local-spectral-reduction.md) · [Band magnitude helper](init-audio-peripheral-state.md)

The local ANF worker at `0x00204b2c` builds its two score arrays from different histories. A magnitude test before updating them can reset the transfer history. This reset is separate from the score-based copies back to the output.

## Two histories in one worker

The beamformer initializer passes N=104 to the ANF constructor at `0x002056a4`. The constructor stores N and obtains separate storage for the following arrays. Each statistics row is four binary32 values; each complex coefficient is two.

| Context pointer | Allocation size | Role |
| --- | --- | --- |
| +0x58 | N × 16 bytes | Statistics for the transfer and the first 36 residual scores. |
| +0x5c | N × 8 bytes | Complex transfer coefficients. |
| +0x60 | 36 × 4 bytes | Residual score output. |
| +0x64 | N × 8 bytes | Temporary complex residual used by the earlier magnitude test. |
| +0x68 | 33 × 16 bytes | Separate statistics for the state decision. |
| +0x6c | 33 × 4 bytes | State score output. |

The two updates call the same row helper at `0x00203024`, which uses the input order to calculate `X × conj(Y)`. Each field keeps the previous value with retention `alpha` and adds the new observation with weight `1 − alpha`. The helper first multiplies the observation by its weight, then fuses the retained contribution. The shared scorer at `0x002030f4` uses both stored powers and both cross components, with a reciprocal denominator as described in the [raw arithmetic](cp0-voice-analysis-arithmetic.md).

```c
// T is the incoming target spectrum and R is the reference operand.
update_rows(rows33, T, R, 33, 0.75f);
score_rows(score33, rows33, 33);

// Separate branch later in the same worker.
update_rows(rowsN, R, T, N, config->retention);
estimate_transfer(transfer, rowsN, N);
score_rows(score36, rowsN, 36);
```

The state bank puts T first, uses exactly 33 rows and passes fixed retention 0.75. Its mean omits row zero and consumes [1,33). In the subsequent transfer-update branch, R comes first and retention is loaded from configuration +4. The update covers all N rows, while only its first 36 feed the scores. Reversing the inputs changes the sign of the newly observed imaginary cross term. Its square in the score does not by itself make the two histories identical: the histories have independent state and can use different retention values.

For a synthetic pair T=(2,2), R=(2,0), zero prior history and retention 0.75, the state-bank cross contribution is (1,1). With reversed inputs and the same hypothetical retention it would be (1,−1). This does not assign that retention to the second bank in the actual configuration.

## Divergence streak and selective reset

Before the 33-row update, the worker applies the previous complex coefficients to make a residual at +0x64. It calls the two-band magnitude helper on both the uncorrected target and that residual. Both calls use edges 4, 16 and 32. Only the first estimate, over bins 4–16 inclusive, participates in the comparison. The float threshold is twice the first estimate of the target; the second band does not control this reset.

For finite magnitudes, equality clears the counter just like a lower residual magnitude. On a strict excess it increments the word at +0x54, stores it, then tests whether it is above 32. Starting from zero, the 33rd qualifying invocation takes this reset branch. These are invocations of the reached path, not milliseconds.

```c
// The residual here was calculated with the previous transfer coefficients.
float target_mag = band_magnitude(T, 4, 16);
float residual_mag = band_magnitude(previous_residual, 4, 16);
if (residual_mag > 2.0f * target_mag) {
    ++divergence_count;
    if (divergence_count > 32) {
        clear_36_scores(score36);
        clear_N_rows(rowsN, N);
        fill_transfer_with_one_plus_zero_i(transfer, N);
        reset_decision_scalars();
        divergence_count = 0;
    }
} else {
    divergence_count = 0;
}
// Continues at the 33-score update.
```

The diagnostic branch clears the 36-float score array and all N transfer-statistics rows, writes complex unity to all N coefficient slots, clears several state words, and sets +0x48/+0x4c to float one. It does not directly clear the 33-row state statistics or reset the separate frame word at +4. The configuration setter at `0x00204ac2` also clears the 36-score and N-row banks and restores complex unity; it **does** reset the frame word at +4. The two reset paths are not interchangeable.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x002056a0..0x002056a8`, `0x00204a3c..0x00204aa8` | N=104 in the checked constructor call and the distinct array allocations. |
| `0x00204c4e..0x00204c6e`, `0x00204d78..0x00204d98` | Opposite operand order, fixed versus configured retention, and the two update and score counts. |
| `0x00203024..0x002030ac`, `0x00203112..0x0020312e` | One common retained-row update and normalized score helper. |
| `0x00204c06..0x00204c4a`, `0x00204e58..0x00204e5c` | Same band edges for both calls, strict first-band comparison, and the two count outcomes. |
| `0x002050ce..0x00205132`, `0x00204ad4..0x00204b10` | Diagnostic and setter resets, with different treatment of the separate frame word. |

## Local literals

| Half-open unpacked range | Content |
| --- | --- |
| `[0x021f94, 0x021f98)` | Pointer to the three band edges already mapped in initialized data. |
| `[0x0223fc, 0x022400)` | Pointer to the previously mapped divergence diagnostic. |
| `[0x0252bc, 0x0252c4)` | Band magnitude scale (about 1.46) and positive accumulator zero. |
| `[0x02b254, 0x02b258)`, `[0x02b3b4, 0x02b3b8)` | Target words for the two allocation veneers used by the constructor. |

These ranges add 24 typed bytes with no new walker roots. Run `python3 -B analysis/verify_cp0_spectral_normalization.py unpacked.bin` (Capstone 5). It checks the pinned image and synthetic arithmetic without running the firmware.
