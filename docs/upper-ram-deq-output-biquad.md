# Upper-RAM dynamic-EQ output biquad

[Русская версия](upper-ram-deq-output-biquad.ru.md)

The stock 1.1.0.90 dynamic-EQ worker passes the [installed type-8 row](xip-type8-eq-coefficients.md), `[b0,b1,b2,−a1,−a2]`, to a separate upper-RAM output filter. It is not the 32-byte per-band analysis recurrence at `0x0035ed84` documented in the [upper-RAM audio map](upper-ram-audio.md). The output filter has a 20-byte coefficient row and a separate 16-byte history per section. The following describes a finite local arithmetic path, not whether a filter is active on hardware.

See also: [Dynamic EQ per-band levels and state](upper-ram-deq-band-analysis.md).

## Caller, rows and histories

The worker builds the count at `C+0x204` and reads the coefficient-array pointer from `C+0x20c` (`0x0c0de92a..0x0c0de932`, `0x0c0de960`). Both nominal output calls (`0x0c0dea1c`, `0x0c0ded56`) pass `C+0x204` as their descriptor, `N = *(C+8)` as the sample count, and the same binary32 scratch pointer for input and output. The veneer `0x0c1b5530` loads odd pointer `0x0035d2e1`; its target begins at `0x0035d2e0`. The callee reads descriptor `[section_count, state_ptr, coeff_ptr]` and separates `N >> 2` four-sample groups and remainder `N & 3` (`0x0035d2e4..0x0035d31e`). The supplied PCM widths are distinct before the two calls; inside this routine the buffers are both binary32.

For each section the four history words in address order are `[x[n−1],x[n−2],y[n−1],y[n−2]]` at offsets `+0,+4,+8,+0xc`. Stores at `0x0035d414..0x0035d420` retain the most recent pair of inputs and outputs after the last group or tail. The one-sample and two-sample tails shuffle the live registers explicitly at `0x0035d432..0x0035d454`; the third tail sample already leaves the right words in the four registers. The next section advances coefficients by `0x14` bytes, histories by `0x10`, then reads the previous section's output as its own input (`0x0035d424..0x0035d430`).

## Exact accumulation order

At each local sample, define the five terms `B0=b0*x[n]`, `B1=b1*x[n−1]`, `B2=b2*x[n−2]`, `F1=(−a1)*y[n−1]` and `F2=(−a2)*y[n−2]`. These names specify operand pairs, **not** five rounded, precomputed products. In each row below, only the first term is a separately rounded multiply. Each remaining term is one fused `acc = round_binary32(acc + coefficient*sample)` in the listed order. The sign of the feedback coefficients is already installed in the coefficient row; this routine adds the products without a separate negation.

| Local sample | Separately rounded seed, then four fused terms | Instruction witness |
| --- | --- | --- |
| Four-sample group, 0 | `F2, B2, B1, F1, B0` | `0x0035d332..0x0035d346` |
| Four-sample group, 1 | `F2, B2, B0, B1, F1` | `0x0035d34a..0x0035d362` |
| Four-sample group, 2 | `B1, B0, B2, F2, F1` | `0x0035d36a..0x0035d37e` |
| Four-sample group, 3 | `B1, B0, B2, F2, F1` | `0x0035d386..0x0035d39a` |
| Tail, 0 | `B2, B1, F1, F2, B0` | `0x0035d3b6..0x0035d3ca` |
| Tail, 1 | `F2, B2, B1, B0, F1` | `0x0035d3d6..0x0035d3ea` |
| Tail, 2 | `B2, B1, B0, F2, F1` | `0x0035d3f6..0x0035d40a` |

## Synthetic split check

Take the previously checked synthetic installed row for `Fs=48000`, `f=2000`, `Q=0.75`, `g=+6` and start all four histories at zero. With `[0.125,−0.75,0.5,−0.25,1,−0.875,0.0625]` as the seven input words, a single local call and a split of three then four local samples differ at `y[3]`. The second call in the split starts with the first call's saved history. This checks the arithmetic consequence of the actual group and tail orders; it does not assert how the shipped app partitions audio frames.

| Host run | Fourth output | Final history `[x[n−1],x[n−2],y[n−1],y[n−2]]` |
| --- | --- | --- |
| One call, 7 words | `0xbe8a81f5` | `0x3d800000 0xbf600000 0x3d0359fe 0xbf4ce2af` |
| Two calls, 3 then 4 words | `0xbe8a81f3` | `0x3d800000 0xbf600000 0x3d0359fe 0xbf4ce2af` |

## Checked file span

Only `[0x19d53c,0x19d540)` is newly classified: four bytes for the `0x0035d2e1` veneer literal. The upper-RAM routine was already a code candidate. No firmware or code root changes.

```sh
python3 analysis/verify_upper_ram_deq_output_biquad.py /path/to/unpacked.bin
```
