# Sensor near-speech: power averages and ANC-dependent decision

English | [Русский](sensor-near-speech-metric.ru.md) · [Caller and frame gates](sensor-frame-processing.md#flags-and-conditional-detector-paths) · [Environment states](sensor-event-state-labels.md)

The local near-speech helper `0x004cb330` in **1.1.0.90** combines an inter-input coherence-like metric and a power-ratio score. Its ANC-on input can enable a second score test which succeeds even when the coherence test fails. This is a per-lane classifier inside `sensor_hub`, not a Bluetooth call speech detector or a measured detection range.

## Inputs and persistent spectra

The constructor calls `0x004cb2b4` at `0x004c8a34` with the live event config plus `0x1dc`. It keeps the resulting pointer in event object E+0xe8 for the first lane. Let N be one such near-speech object and P the configuration pointer at N+0x28. For lane i, the call at `0x004c932a` supplies packed spectra A and B from pointer fields E+0x64+12i and E+0x70+12i, and scalar spectra `a` and `b` from E+0x68+12i and E+0x74+12i. Those are logical inputs, not verified microphone identities.

The worker updates the power arrays F and G at N+0x18 and N+0x1c for bins 0 through floor(N.word_at_14/2), inclusive. Each update uses separately rounded binary32 arithmetic: `F[k] = 0.7f * F[k] + 0.3f * a[k]` and likewise G from b. These arrays survive the decision, including a failed detection.

The call at `0x004cb3bc` to `0x0054f190` updates a third packed array H at N+0x20. At interior bins the fresh complex term is **B times conjugate(A)**, mixed as `0.7f * old + (1.0f - 0.7f) * fresh`. The two endpoints use real products. The scan below reads each chosen bin at packed indices 2k−1 and 2k. Its coherence formula describes an interior band, not the packed endpoints.

## Band statistics

The same inclusive bin range `[P.word_at_1c, P.word_at_20]` feeds two statistics. For a nonempty interior range and finite, positive powers:

1. Sum the updated F and G separately, then divide `sum(G) / (sum(F) + ε)`. The inline float-bit approximation at `0x004cb3d6..0x004cb428` approximates log₂ of that ratio. Multiplication by ≈3.0103 at `0x004cb4c6` gives the **ratio score**, approximately 10 log₁₀ of the ratio. This is not a calibrated sound level.
2. Sum each bin's `sqrt((Re(H[k])² + Im(H[k])²) / (F[k]*G[k] + ε))` and divide by the number of bins. The mean is stored at N+0x24 via `0x004cb4ba`. This is a mean of per-bin magnitudes, not a magnitude formed after summing the complex terms. Both denominators use the local binary32 constant ε ≈ 10⁻⁷.

A separate operation at `0x004cb3ec..0x004cb434` calls the shared log₁₀ approximation on `sqrt(sum(F)) * 2⁻²²`. Its returned float is overwritten on the ordinary path before the decision. It is not a third threshold. Logging at `0x004cb510..0x004cb53c` scales the inline log₂ approximation by a separate ≈301.03003 factor and the coherence mean by 100.0 before signed integer conversion; it does not feed those integers back to the classifier.

## Threshold selection and return

The caller reads `anc` from byte E+0x4c and `env` from byte +0xa4 of the environment object pointed to by E+0xd4+4i. The env comparison is unsigned. It does not read the separate copy at E+0xd8. Offsets below refer to **live parameters P**, not fixed flash thresholds.

| Selectors | Coherence cut | Primary ratio-score cut |
| --- | --- | --- |
| anc = 0, env < 2 | +0x0c | +0x04 |
| anc = 0, env ≥ 2 | +0x14 | +0x04 |
| anc ≠ 0, env < 2 | +0x0c | +0x08 |
| anc ≠ 0, env ≥ 2 | +0x14 | +0x10 |

For finite metrics, the primary test at `0x004cb4be..0x004cb4ec` requires **coherence below** its cut and **score above** its cut. On failure, `0x004cb4ee..0x004cb4fe` separately accepts a score **above** P+0x24 when anc is nonzero, without a coherence check. Equality fails each strict comparison.

```c
bool primary = (coherence < coh_cut) && (ratio_score > score_cut);
bool override = (anc != 0) && (ratio_score > P.float_at_24);
N.count = (primary || override) ? N.count + 1u : 0;
return signed32(N.count) >= P.signed_limit_at_18;
```

The counter at N+0x10 uses a 32-bit increment on a qualifying call and clears on a failed call. The final comparison at `0x004cb544..0x004cb54e` is signed and inclusive. For a positive limit the helper returns 1 once that many consecutive calls qualify, and 0 after a failure. It does not clear a qualifying count merely because the limit is reached. The caller stores the returned word at E+0xec+4i; this tracks calls, not milliseconds.

Example using invented cuts: with coherence exactly at its cut and score 61, the primary test fails even if the primary score cut is lower than 61. If the second score cut is 60, a nonzero ANC input qualifies this call; a zero ANC input does not. A score of exactly 60 does not qualify through the second test. These are logic examples, not operating values.

## Data spans

| Half-open unpacked range | Direct use |
| --- | --- |
| `[0x1d8018, 0x1d8030)` | Six literal words loaded by shared `0x0054f12c`, including 1/log₂(10). |
| `[0x1f2df4, 0x1f2dfc)` | 0.7f and 0.3f for spectral smoothing. |
| `[0x1f2dfc, 0x1f2e18)` | Zero, ε, and five coefficients used by the local log₂ approximation. |
| `[0x1f2e18, 0x1f2e20)` | Score factor ≈3.0103 and separate log input scale 2⁻²². |
| `[0x1f2e20, 0x1f2e28)` | Two integer-diagnostic scales. |

These disjoint ranges add **76 typed bytes**. Reproduce with `python3 -B analysis/verify_sensor_near_speech_metric.py unpacked.bin` (Capstone 5). It checks the pinned image and synthetic cases without executing the firmware or testing the earbuds.
