# CP0 post-filter: shaping run gains before the transpose

English | [Русский](cp0-postfilter-run-gain-curves.ru.md) · [Run ratios and smoothed history](cp0-postfilter-run-smoothing.md) · [Later complex-bin mix](cp0-complex-audio-gain.md)

Stock **1.1.0.90** slot 0 converts its updated run histories into a global scalar and two groups of run curves. It then uses each **current capped ratio**, separately from the smoothed history, to form another nonlinear shape before the known weighted transpose. This is the ordinary finite local arithmetic for 40 runs; no parameter defaults, model contents or active hardware route are inferred.

## Three parameter pairs and reused arrays

Let **P** be the parameter block reached through context +`0x64`. The global argument is the larger of the two summary values proved in the [preceding stage](cp0-postfilter-run-smoothing.md). For individual runs, the argument h is the **updated history** from the array at context +`0x18`. The same curve is applied with three different parameter pairs:

```text
curve(h,f,t) = b32(f + b32(b32(1.0-f) / b32(1.0 + b32(t / b32(h+eps)))))
```

| Destination on the ordinary path | h | f | t |
| --- | --- | --- | --- |
| Global scalar G | Larger summary | P+`0x54` | P+`0x58` |
| Run curve J, runs `[0,25)` | Latest H[j] | P+`0x5c` | P+`0x64` |
| Run curve J, runs `[25,40)` | Latest H[j] | P+`0x60` | P+`0x68` |

`b32` rounds one operation to binary32. The additive denominator value `eps` is the previously mapped `0x2edbe6ff`. The two run loops write J through context +`0x0c`, replacing the earlier gathered numerator words. The next loop writes `FMA32(-J[j],G,1.0)` through context +`0x10`, replacing the earlier gathered denominator words; this complement is rounded once, not evaluated as two binary32 operations.

## Nonlinear shape and transpose

For this step **R[j]** is the capped ratio in the array reached through context +`0x14`, not H[j] and not J[j]. For ordinary finite arguments with positive divisors and log input, the binary32 operation sequence is:

```text
B = FMA32(-J[j],G,1.0)
E = exp32(-R[j])
U = b32(b32(b32(1.0+R[j])*E)*B)
S = b32(1.0 / b32(1.0 + b32(U / b32(1.0-B))))
out_run[j] = exp32(b32(log32(S)*P[+0x14]))
```

`FMA32` rounds its combined product/add once; `log32` and `exp32` denote the checked [local binary32 implementations](ram2-pcm-log-exp.md). The firmware writes S through context +`0x0c` before a separate pass performs log, multiply and exp in place. The transpose at `0x00206f6c` consumes the resulting run array and writes the per-bin curve through context +`0x3c`, using the [same run layout and weights](init-audio-state.md) as the gathers. This is not a single power operation or a direct multiplication of the spectrum by J.

For a finite host example, set the global and per-run h to 0.5, the global pair to (0.25,0.25), the head pair to (0.5,0.5) and the tail pair to (0.25,1). This gives G=0.75, head J=0.75 and tail J=0.5. For R=0.5 in both cases, the first exponential is **`0x3f1b4598`**; S is **`0x3f15ea95`** for the head and **`0x3ecb78a2`** for the tail. With a synthetic exponent multiplier 0.5 the two final run words are **`0x3f43e78e`** and **`0x3f2161ec`** using the checked local math. For the head, taking the square root directly instead would give **`0x3f43e78f`**. These are host computations, not default settings.

| Stock witness | Local evidence |
| --- | --- |
| `0x00206e20..0x00206e5c` | Choose the larger history summary and compute the separate global scalar. |
| `0x00206e60..0x00206e8a`, `0x00206ea8..0x00206ed2` | Two run intervals use different parameter pairs but the same ordered arithmetic and destination array. |
| `0x00206ede..0x00206f38` | Fused complement, current R read, negative exponential and staged normalization. |
| `0x00206f3e..0x00206f6c` | Separate log/multiply/exp pass and handoff to the already mapped transpose. |

No new data ranges or code roots are claimed. The [read-only checker](../analysis/verify_cp0_postfilter_run_gain_curves.py) pins the stock image and witnesses these host examples.

```sh
python3 analysis/verify_cp0_postfilter_run_gain_curves.py unpacked.bin
```
