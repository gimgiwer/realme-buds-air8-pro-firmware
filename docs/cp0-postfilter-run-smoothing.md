# CP0 post-filter: per-run ratios and split smoothing summaries

English | [Русский](cp0-postfilter-run-smoothing.ru.md) · [Known weighted gather and transpose](init-audio-state.md) · [Later gain and mix](cp0-complex-audio-gain.md)

The stock **1.1.0.90** slot-0 post-filter gathers two different power arrays using the same fixed run layout and the same ordinary DSP coefficients. It divides those run sums, caps each ratio, then updates a per-run history with a separately derived retention factor. This is the finite local 257-bin, 40-run path, not an inspection of model parameters or a measurement on hardware.

See also: [CP0 postfilter: gain curves for two spectral groups](cp0-postfilter-run-gain-curves.md).

## Gathered ratios and the separate smoothing factor

Let **C** be this worker's context. It reads the bin count **N** from C+`0x00` and run count **M** from C+`0x08` (`0x0020696a`, `0x0020698c`). The checked setup uses **N=257, M=40**. The first weighted gather at `0x00206cc0` takes C+`0x24` as its source and writes C+`0x10`. The second at `0x00206cd0` takes C+`0x20` as source and writes C+`0x0c`. These are pointers to separate arrays. The preceding scalar loop fills the two sources from the same per-bin power factor P, using `(1−m)²×P` for C+`0x24` and `m²×P` for C+`0x20`, with the multiplications rounded separately (`0x00206c6c..0x00206cb4`). The shared run layout and weights are already documented; the pointers checked here are the literals actually passed at those two calls.

Use `A` for the newly gathered numerator at C+`0x0c`, `B` for the denominator at C+`0x10`, and `H` for the retained array reached through C+`0x18`. `sum32` means an ascending binary32 sum starting at positive zero. `b32` rounds one operation and `FMA32` rounds a multiply-plus-add once. The existing `eps` word is `0x2edbe6ff` and the existing upper retention bound is `0x3f733333` (approximately 0.95).

```text
for each run j:
    R[j] = min(100.0,b32(A[j] / b32(B[j]+eps)))

Snum = sum32(C[+0x24][5:min(N,81)])
Sden = sum32(C[+0x1c][5:min(N,81)])
q = b32(Snum / b32(Sden+eps))
p = params[+0x18]        # params pointer is at C+0x64
lambda = min(retention_cap,FMA32(q,b32(1.0-p),p))
for each run j:
    H[j] = FMA32(H[j],lambda,b32(R[j]*b32(1.0-lambda)))
```

The individual ratio R is written through C+`0x14` before that blend. For the ordinary N=257 branch, the retention calculation uses **bins [5,81)**, not run indices and not the mean of R. The code also has a branch at `0x0020709c` that inserts the separately stored positive zero for q when N is at most 5; it does not calculate the aggregate on that branch. The analysis below stays on the named normal path. No parameter default is inferred.

## Updated history and two different means

After updating H, the worker takes `b32(sum32(H[0:25])/25.0)` and `b32(b32(sum32(H[25:40])*tail_scale)/15.0)`. The tail factor is the stock binary32 word **`0x3f19999a`** (about 0.6). It multiplies the tail sum **before** division; it does not scale the first mean. The larger of those two finite values is selected before the existing epsilon is added at `0x00206e48`. Farther downstream the transpose call `0x00206f6c` receives another literal copy of the same two pointers; this is not a second coefficient bank.

For a finite host check, a gathered pair A=200, B=1 produces the cap of 100; A=0.5, B=1 produces 0.5. With synthetic q=p=0.5, retention is 0.75 and a history of 0.75 updated with R=0.5 gives **0.6875**. Separately, a tail sum of **0.3125** in 15 runs yields **`0x3c4ccccd`** with the observed multiply-then-divide order, versus **`0x3c4cccce`** if the two steps are reversed. Those are host arithmetic examples, not measured gains.

| Stock witness | Local evidence |
| --- | --- |
| `0x00206cb6..0x00206d14` | Two gather bindings, per-run epsilon and cap, output ratio array. |
| `0x00206d16..0x00206da8` | Separate aggregate, bounded retention, and rounded/fused history update. |
| `0x00206daa..0x00206e48` | Fixed 25-run head, scaled tail and larger-mean selection. |
| `0x00206f60..0x00206f6c` | Original layout and weight pointers passed again to the existing transpose veneer. |

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x023f14,0x023f24)` | Two gather pointers: `0x2001e2b0` (known layout) and `0x200cc610` (known weights), then cap `0x42c80000` and tail factor `0x3f19999a`. |
| `[0x0241d8,0x0241e0)` | Duplicate layout and weight pointers at the transpose call. |
| `[0x0241e8,0x0241ec)` | Positive zero supplied by `0x0020709c` to the short aggregate branch. |
| `[0x02b304,0x02b308)` | Thumb pointer `0x0c105d71` read at `0x0020e1d2` for the transpose. |
| `[0x02b354,0x02b358)` | Thumb pointer `0x0c105d25` read at `0x0020e222` for the weighted gather. |

This adds **36 typed bytes** without adding walker roots or reclassifying the coefficient arrays. The [read-only checker](../analysis/verify_cp0_postfilter_run_smoothing.py) pins the stock image and witnesses the finite operations.

```sh
python3 analysis/verify_cp0_postfilter_run_smoothing.py unpacked.bin
```
