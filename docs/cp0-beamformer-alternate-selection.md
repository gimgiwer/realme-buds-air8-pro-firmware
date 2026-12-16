# CP0 beamformer: alternate pair selection from two power tracks

English | [Русский](cp0-beamformer-alternate-selection.ru.md) · [Final output routing](cp0-beamformer-output-routing.md) · [Different complex-weight worker](cp0-beamformer-complex-output.md)

On the nonzero-control route of stock **1.1.0.90** slot 0, the alternate renderer selects one intact complex pair per bin. It weighs the two power comparisons using separate tracked sums from a fixed low-bin interval. The weights affect the choice, not the sample values copied to the output. This is the ordinary finite local path with initialized arrays and **N >= 16**, not a microphone assignment, an observed direction or a measured acoustic response.

See also: [CP0 beamformer: 32 nonzero control weights](cp0-beamformer-control-taper.md).

## Reference window and the tracked sums

The call `0x002057dc` passes X and Y in r1/r2, output in r3 and the count N as the fifth argument to `0x002046bc`. Each input bin is two binary32 words in real/imaginary order. The unrolled sums at `0x002046dc..0x00204962` read bins **2 through 15 inclusive** from each input, starting with the power of bin 2 plus stored positive zero. The sequence then adds each power in ascending bin order, with a binary32-rounded addition for each bin. It is a sum, with no division by the 14-bin count. A bin power is `FMA32(re,re,b32(im*im))`.

Let **C** be the renderer context passed in r0. `0x00204914` reads its parameter pointer from C+`0x04`, then `0x00204946` reads retention **α** at parameter +`0x18`. The renderer keeps separate old tracked sums in C+`0x48` (X) and C+`0x4c` (Y). The rounded power fold and weighted update can be written as:

```text
power(z) = FMA32(z.re,z.re,b32(z.im*z.im))
sum(z) = fold_b32_add(+0, power(z[2]), ..., power(z[15]))

feed = b32(1.0 - alpha)
TX = FMA32(oldX,alpha,b32(feed*sum(X)))
TY = FMA32(oldY,alpha,b32(feed*sum(Y)))
C[+0x48] = TX; C[+0x4c] = TY
d = b32(b32(TX+TY) + eps)
kX = FMA32(b32(TX/d),blend,1.0)
kY = FMA32(b32(TY/d),blend,1.0)
```

`b32` rounds one operation to binary32, and `FMA32` rounds a multiply-plus-add once. `eps` is `0x0da24260` (about 1e-30) and `blend` is `0x3e99999a` (about 0.3). The scale for X uses **its own** TX; the scale for Y uses its own TY. Both use the newly stored tracks, not the pre-update words.

## Per-bin choice and local return

For each bin in `[0,N)`, `0x002049b8..0x00204a0c` computes both powers again and forms `b32(kX*power(X[i]))` and `b32(kY*power(Y[i]))`. If the finite X score is **strictly greater** than the Y score, the renderer copies the entire Y pair. Otherwise, including equality, it copies the entire X pair. It does not scale a pair, average the inputs or combine one component from each. The 14-bin interval affects the shared weights, not the range of output bins.

Only a Y selection increments the local counter. For an ordinary positive N, `MUL` then `UDIV` at `0x00204a12..0x00204a18` return the integer quotient `100*Y_count/N`, discarding the remainder. The caller does not use this percentage to choose its output; as shown in the [routing report](cp0-beamformer-output-routing.md), it copies the entire alternate output after the call.

With synthetic **N=17**, retention **0.5** and zero old tracks, set X bin 2 to **(2,0)** and Y bin 15 to **(1,0)** with the other reference-window pairs zero. The raw sums are **4** and **1**, producing tracks **2** and **0.5**, and kX/kY words **`0x3f9eb852`** and **`0x3f87ae15`**. Outside the reference window, X bin 0 **(1,0)** and Y bin 0 **(0,1)** have equal raw powers but the weighted comparison selects Y. With equal updated tracks those same two pairs tie on weighted power and X wins. The synthetic choices of Y at bins 0 and 2 give a local return of **11**, not 12. This tests static arithmetic and source selection on a host.

| Stock witness | Evidence |
| --- | --- |
| `0x002046dc..0x00204962` | Two fixed 14-bin sums and positive-zero seed. |
| `0x00204914..0x0020499e` | Retention, two track updates, one denominator and two own-track scale factors. |
| `0x002049b8..0x00204a18` | Weighted comparison, whole-pair copies, Y-only count and truncated quotient. |

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x021b58,0x021b64)` | Three direct loads: positive zero `0x00000000`, denominator epsilon `0x0da24260`, blend `0x3e99999a`. |

This adds **12 typed bytes** without adding walker roots. The [read-only checker](../analysis/verify_cp0_beamformer_alternate_selection.py) pins the stock image and witnesses the finite sums, branch and return.

```sh
python3 analysis/verify_cp0_beamformer_alternate_selection.py unpacked.bin
```
