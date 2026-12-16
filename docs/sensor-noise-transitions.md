# Sensor noise: how one score can advance several counters

English | [Русский](sensor-noise-transitions.ru.md) · [Score calculation](sensor4-modes.md#noise-scoring-and-state-retention) · [State names](sensor-event-state-labels.md)

The five-state `NOISE_STATUS_*` detector can report an intermediate class before the proposed one has enough evidence. If it does, it carries the counts for more distant classes into the new row. The [four-state environment detector](sensor-event-state-labels.md) uses different thresholds and counters.

## From score to proposal

In the worker at `0x004cb860`, let `N` be the noise object, `P` its live parameter pointer at +4, and `i` the retained state at +0xc. Reset seeds both state words with 3. Each call clears byte +0x138, but not every call produces a score. When the accepted count reaches the configured total, `0x004cb9c6..0x004cba04` computes two means, multiplies them by the binary32 weights at P+0xa4 and P+0xa8, adds the products and stores score `x` at N+0x114.

The existing five-halfword table at `0x004cba10` selects a row by **retained state**, not by the score. The four columns are byte offsets of binary32 thresholds relative to P. The tests execute from left to right and stop at the first match. If none matches, the proposal is **2**. This describes finite operands; it assumes no fixed ordering of thresholds.

| i | Branch target | U: x > U → 4 | Z: x < Z → 0 | Q: x < Q → 1 | M: x ≥ M → 3 |
| --- | --- | --- | --- | --- | --- |
| 0 | `0x004cba74` | +0x04 | +0x1c | +0x18 | +0x10 |
| 1 | `0x004cbef8` | +0x04 | +0x20 | +0x14 | +0x10 |
| 2 | `0x004cbf1c` | +0x04 | +0x20 | +0x18 | +0x10 |
| 3 | `0x004cbf54` | +0x04 | +0x20 | +0x18 | +0x0c |
| 4 | `0x004cbf7c` | +0x08 | +0x20 | +0x18 | +0x0c |

For example, row 0 joins row 2 at `0x004cbf38`, skipping row 1's +0x14 load. Row 4 takes the lower tests at `0x004cbf62` when the score is **at or below** its upper cut. The final choice at `0x004cc400..0x004cc40e` includes equality in class 3. The worker stores the proposal in N+0x10, a scratch word it can overwrite during the scan.

## Counter row and direction

Both matrices use five 32-bit words per row. Counter `C[i][k]` is at N+0x90+20i+4k, limit `L[i][k]` at P+0x30+20i+4k. For proposal `t`, the code at `0x004cbf8c..0x004cc208` increments these columns of the current row and zeros all its other columns:

- **Up** (t > i): i+1 through t, inclusive.
- **Down** (t < i): t through i−1, inclusive.
- **Same** (t = i): only the diagonal i. The branch at `0x004cc2cc` skips the limit scan.

The upward scan at `0x004cc214` visits **4 → 0**, the downward scan at `0x004cc2ce` visits **0 → 4**. Each compares the updated count with its limit as **signed** words. On a match (count ≥ limit), it writes that column to N+0x10 and commits the first match different from i. With strictly positive limits, cleared columns cannot qualify. The machine code still tests them; a zero limit can qualify even outside the incremented interval.

On a change, `0x004cc28a` or `0x004cc33e` fills part of the destination row with zeros via `0x00541220`. The shared call at `0x004cc372` copies any remaining words from the source row via `0x00541128`. These helpers count **words**, not bytes. The event byte and retained word are written at `0x004cc384..0x004cc388`.

## Reconstruction and example

Here `P[offset]` reads a float at a byte offset. The code models one completed score update, omitting diagnostics. The 32-bit counter increments wrap.

```c
int t = x > P[U] ? 4 : x < P[Z] ? 0 : x < P[Q] ? 1 : x >= P[M] ? 3 : 2;
N.tentative = t;
bool up = t > i;
int lo = up ? i + 1 : t;
int hi = up ? t + 1 : i + (i == t);
for (int k = 0; k < 5; ++k)
    C[i][k] = (lo <= k && k < hi) ? C[i][k] + 1u : 0;
if (t != i) {
    for (int n = 0; n < 5; ++n) {
        int j = up ? 4 - n : n;
        if (signed32(C[i][j]) < signed32(L[i][j])) continue;
        N.tentative = j;
        if (j == i) continue;
        for (int k = 0; k < 5; ++k)
            C[j][k] = (up ? k > j : k < j) ? C[i][k] : 0;
        N.changed = 1;
        N.retained = j;
        break;
    }
}
```

Synthetic example: start in 1 with a zero row, propose 4 and use limits 1, 2 and 3 for destinations 2, 3 and 4. Row 1 becomes `[0,0,1,1,1]`. Columns 4 and 3 fail; 2 succeeds. The detector commits 2 and initializes row 2 to `[0,0,0,1,1]`. A later proposal of 4 can therefore build on that first observation. These are illustrative limits, not recovered defaults or measured timing.

## Data spans

| Half-open unpacked range | Direct use |
| --- | --- |
| `[0x1f375c, 0x1f3760)` | `0x004cbb98`: binary32 2⁻²³ for the unsigned conversion path. |
| `[0x1f37ac, 0x1f37c8)` | Seven binary32 coefficients loaded at `0x004cbbd8..0x004cbc1c` in the small-argument path. These and the preceding scale are upstream arithmetic, not state thresholds. |
| `[0x1f3c1c, 0x1f3c24)` | `0x004cc376`: change diagnostic format `[%s]...`. |
| `[0x1f3c24, 0x1f3c3f)` | `0x004cc378`: `assist_noise_status_change`. |
| `[0x1f3c40, 0x1f3c44)` | `0x004cc390`: binary32 10,000. Only the diagnostic scales and truncates the score to an integer. |
| `[0x1f3c44, 0x1f3c57)` | `0x004cc394`: `sum_energy = %de-4`. |

These six spans add **90 bytes**. The previously mapped branch table and counter diagnostic are not counted again. Run `python3 -B analysis/verify_sensor_noise_transitions.py unpacked.bin` with Capstone 5. The check reads the pinned image and runs synthetic examples, not firmware.
