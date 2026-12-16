# Spatial playback: delay-stage prefilter and scratch history

English | [Русский](xip-spatial-delay-prefilter.ru.md) · [Delay rings](xip-spatial-delay-rings.md) · [FIR block](upper-ram-spatial-fir-block.md) · [Separate rate expansion](xip-spatial-transition-control.md)

At the beginning of the local spatial delay stage in **1.1.0.90**, three scratch buffers take new samples after retained prefixes. The third receives a separate stateful prefilter. Its result modifies the working output before the delay-ring steps documented separately. This is the ordinary finite stage, not the preceding FIR or the high-rate decimator.

See also: [Spatial PCM: mixing paired delay lines](xip-spatial-delay-pair-mix.md).

## Three scratch prefixes

At `0x0c0e040c..0x0c0e0442`, the worker reads three prefix lengths K from C+4, C+8, C+0xc. For the existing spatial preset at `0x23dc30`, those words are **115, 215, 215**. It appends N working input words to each scratch buffer at its own index K. The **first two** get the same first input, the third gets the second input; there is no averaging at this copy. The descriptor lengths for the six rings, starting at preset +0x10, are separate.

The prefilter call context supplies a four-word history: for the first checked lane the caller loads it from C+0xb8 at `0x0c0df89c`. The stage reads it through the pointer recovered at `0x0c0e0448` and filters the just-appended portion of the third scratch buffer **in place**. It saves the final history at `0x0c0e04ae..0x0c0e04ba` in order **[x1,x2,y1,y2]**, with index 1 meaning most recent and 2 meaning one earlier.

## Ordered filter and subtractive mix

The exact words at `0x0c0e06d4..0x0c0e06e4` are **a2** `0x3e8269f3`, **b0** `0x3e12eff4`, **b1** `0x3e92eff4`, **a1** `0xbf2e4506` and **k** `0x3e99999a` (about 0.3). The first multiply is separate; the next four operations each fuse their multiply and sum. There is one subsequent fused subtract into the current working output; it is not a two-instruction scale and subtract. This follows `0x0c0e0480..0x0c0e04a2` and `0x0c0e04be..0x0c0e04e4`. Let R32 round to binary32 and FMA round once:

```text
t = R32(-a2*y2)
t = FMA(b0, x2, t)
t = FMA(b1, x1, t)
t = FMA(-a1, y1, t)
y = FMA(b0, x, t)
swap_history_to(x, x1, y, y1)
work = FMA(-k, y, work)
```

For finite synthetic input [0.75, −0.5, 0.125, −0.25], history [0.1, −0.2, 0.3, −0.4] and prior working output [0.25, −0.25, 0.75, 0.125], each converted to binary32 first:

| Item | Words in order |
|---|---|
| Filtered scratch | `0x3ed3d42e 0x3eb9e451 0x3dfd9e65 0xbda3afaa` |
| Working mix | `0x3e00e717 0xbeb7c47f 0x3f367d43 0x3e188d8d` |
| Saved history | `0xbe800000 0x3e000000 0xbda3afaa 0x3dfd9e65` |

Rounding the last multiply separately before the subtraction would change the first working mix word to `0x3e00e718`. The two examples differ by one representable step. They do not measure acoustic output.

## Which scratch words are retained

The calls at `0x0c0e058a`, `0x0c0e0594` and `0x0c0e059e` give the copier source P+N, destination P and word count K, for each scratch P. The veneer `0x0c1b5b00` holds the odd target `0x0035d165`. At `0x0035d164` the routine copies in ascending word order, from its first pointer to its second. Thus the next block keeps **P[N..N+K)** as **P[0..K)**; where these slices overlap the forward order is appropriate because the destination is below the source. It is not a byte count and it does not reverse the prefix.

For example, with K=3 and N=2, scratch [a,b,c,x,y] becomes prefix [c,x,y]. For the third scratch, the just-appended entries are already filtered when this copy occurs. This history shift is distinct from the four saved recurrence words and from the six feedback-ring cursors.

## Checked file spans

| Half-open range | Evidence |
|---|---|
| `[0x0c86d4,0x0c86e8)` | Five binary32 operands loaded at `0x0c0e044c`, `0x0c0e0460`, `0x0c0e0464`, `0x0c0e0468` and `0x0c0e04be`. |
| `[0x19db0c,0x19db10)` | Thumb copy target loaded at `0x0c1b5b02`. |

These **24 bytes** add no walker roots; both the stage and the copy routine were already reached. Verify without running firmware:

```sh
python3 analysis/verify_xip_spatial_delay_prefilter.py unpacked.bin
```
