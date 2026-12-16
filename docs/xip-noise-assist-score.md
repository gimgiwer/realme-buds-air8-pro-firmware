# Main MCU noise assist: band accumulation and reported score

English | [Русский](xip-noise-assist-score.ru.md) · [Setup and result source](xip-noise-assist-setup.md) · [Counter consumer](main-anc-event-consumers.md)

Static evidence from **1.1.0.90**. This follows the active local noise worker at `0x0c0e2708` from its internal per-bin estimates to the binary32 score written at `W+0x114`. The words below are part of the checked MCU configuration, not app settings, dB SPL values, or proof that this path ran on the earbuds.

## Bin groups and polling

Let `S` be the noise subrecord at configuration +0xe4, stored in the worker at `W+4`. Its +4 word initializes both label words `W+0x0c/+0x10`; the initialized value is **4**. As traced in the [setup](xip-noise-assist-setup.md#when-the-band-setup-runs), `S+0x98..+0xa4` holds **100, 400, 1000, 2000**, which yield `b0,b1,b2,b3 = 1,6,16,32` at 16,000 Hz and transform size 256. The inclusive processing limits remain 1 through 32; the three sums do **not** all include their upper endpoints.

In the spectral-update path, at `0x0c0e2920..0x0c0e292c` the worker stores a revised estimate in `W+0x120`'s bin array. It adds that stored value to band sum A in `W+0xf4` for `[b0,b1)` (`0x0c0e2930..0x0c0e2950`), or band sum B in `W+0xf8` for `[b1,b2)` (`0x0c0e2cc4..0x0c0e2cdc`). The further `[b2,b3)` sum in `W+0xfc` is separate and does not enter the reported score calculation traced below (`0x0c0e2ce8..0x0c0e2d02`). In the checked geometry these bands contain 5, 10 and 16 bins, while the last processed bin, 32, lies outside all three sums.

The maximum candidate tested in the warm spectral path uses only bin indices **1–32** (`0x0c0e2b14..0x0c0e2b22`). After the bin loop, `0x0c0e27b8..0x0c0e27dc` retains it in `W+0x110` only if greater than the previous value. The separate warmup field `W+0x134` increments while at most six (`0x0c0e27b2/0x0c0e2b48..0x0c0e2b4e`). The poll counter at `W+0x118` is different: `0x0c0e27ca..0x0c0e27e2` increments it and takes the poll path only on **equality** to `S+0x2c = 16`, then that path clears the counter. These are counts of local invocations, not milliseconds.

## Accepted polls and weighted score

At each poll, `0x0c0e2d62..0x0c0e2dca` computes two retained values with the stored powers and band widths. For A, the expression is `fmaf(f32(f32(sum_A * 2^-46) / (b1-b0)), 400.0f, f32(old_A * 0.6f))`; B uses `sum_B`, `b2-b1` and `old_B`. These retained values are written to `W+0x100/+0x104` even if the poll later fails its admission test. The additional writes to `W+0xf4/+0xf8` are temporary: the poll clears all three running band sums and the retained peak (at `0x0c0e2de4..0x0c0e2df0`).

Only a retained peak **strictly below** `S+0x28 = 100.0f` admits the pair (`0x0c0e2dce..0x0c0e2dda`). At `0x0c0e2f54..0x0c0e2f76` admission adds the pair to `W+0x108/+0x10c` and increments `W+0x11c`. A rejected poll leaves that acceptance count unchanged, so qualifying polls need not be consecutive. The publish path requires exact equality to `S+0x30 = 5` (`0x0c0e2df4..0x0c0e2df8`). It divides the two accumulators separately by that count, stores the means back, clears the count and stores the weighted score to `W+0x114` (`0x0c0e2dfc..0x0c0e2e34`). The actual combination is a rounded `mean_B × 0.3f` followed by a fused add of `mean_A × 0.7f`, not two rounded products and a separate sum. Later transition paths can clear the mean fields; the stores of the means are not a claim that the next accepted series always starts from those values.

For a host-only example, let the two carried values start at zero and the raw sums be `5 × 2^46` and `20 × 2^46` in the checked geometry. The poll gives **400 and 800** before admission. In a separate synthetic sequence, supply these same two poll outputs five times with peaks below 100 and insert polls at exactly 100 and above it. Neither advances the count, and the fifth accepted pair gives means 400 and 800 and a score of **520** (binary32 `0x44020000`). Neither example uses device samples.

## Direct level thresholds

After publishing the score, the function compares it with stored floats. This table identifies the **finite comparisons** and candidate label cases only. Separate persistence counters may change which label is eventually stored or reported; this is not a reconstruction of that counter matrix or a claim that the labels are user-facing modes.

| Subrecord offset | Initialized float | Direct comparison and role |
| --- | ---: | --- |
| `+0x08` | 320 | `0x0c0e2e3e..0x0c0e2e5c`: higher score takes the upward label-4 proposal from other labels. |
| `+0x0c` | 60 | `0x0c0e30f8..0x0c0e3104`: current label 4 considers lower candidates at or below this score. |
| `+0x10` | 3 | `0x0c0e3238..0x0c0e3248/0x0c0e3340..0x0c0e3356`: score below this value proposes 2 rather than 3 after earlier tests. |
| `+0x14` | 17 | `0x0c0e31f4..0x0c0e3208/0x0c0e331a..0x0c0e3336`: another label-2 versus label-3 threshold; equality takes 3. |
| `+0x18` | 1.5 | `0x0c0e2f90..0x0c0e2fa8`: below it, current label 1 keeps candidate 1, subject to earlier gates. |
| `+0x1c` | ≈0.2 | `0x0c0e31e6..0x0c0e31f2/0x0c0e32f4..0x0c0e32fc`: below the threshold can propose label 1. |
| `+0x20` | 0.25 | `0x0c0e2e60..0x0c0e2e78`: below it, current label 0 keeps candidate 0, subject to earlier gates. |
| `+0x24` | ≈0.1 | `0x0c0e2f80..0x0c0e2f8c/0x0c0e3210..0x0c0e321a`: below it can propose label 0 from a different current label. |

## Half-open byte evidence

The first five rows **promote 72 bytes** inside the existing bounded configuration; the final two add **16 newly typed XIP literal bytes**. The intervening persistence matrix and adjacent unknown words are not promoted.

| Unpacked range | Confirmed data |
| --- | --- |
| `[0x241d38, 0x241d3c)` | Noise reset label seed, read at `0x0c0e25d4`. |
| `[0x241d3c, 0x241d5c)` | Eight label comparison floats. |
| `[0x241d5c, 0x241d68)` | Strict peak threshold, poll interval and accepted-poll count. |
| `[0x241dcc, 0x241ddc)` | Four frequency values used at setup. |
| `[0x241ddc, 0x241de4)` | Exact binary32 output weights `0x3f333333/0x3e99999a`, read at `0x0c0e2e26/0x0c0e2e22`. |
| `[0x0cab50, 0x0cab54)` | Zero used to initialize the per-invocation peak at `0x0c0e27aa/0x0c0e27fa`. |
| `[0x0cabf0, 0x0cabfc)` | Scale 2⁻⁴⁶, retention ≈0.6 and post-divide factor 400; readers `0x0c0e2d78/0x0c0e2d84/0x0c0e2d9c`. |

```sh
python3 -B analysis/verify_xip_noise_assist_score.py unpacked.bin
```

The [checker](../analysis/verify_xip_noise_assist_score.py) pins the stock image, direct loads and arithmetic and evaluates synthetic checkpoints on the host. It does not execute firmware.
