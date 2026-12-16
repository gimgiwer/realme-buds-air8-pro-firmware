# Spatial playback: two delay pairs and their mix order

English | [Русский](xip-spatial-delay-pair-mix.ru.md) · [First delay ring](xip-spatial-delay-rings.md) · [Prefilter and retained scratch](xip-spatial-delay-prefilter.md) · [Separate FIR block](upper-ram-spatial-fir-block.md)

The local spatial delay stage in **1.1.0.90** updates four more rings after finishing the first-ring loop. It handles them as **two ordered pairs**. Their contributions modify the same working output word one after the other, and each pair uses both **old** cell values. This describes the compiled finite calculation, not measured playback.

See also: [Spatial PCM: which buffers reset on transitions](xip-spatial-transition-clears.md).

See also: [Spatial PCM: two blocks through the delay stage](xip-spatial-delay-block-replay.md).

## Scratch heads and four distinct scales

The ordinary first-lane caller at `0x0c0df8a6` passes the six descriptors in preset order. The worker at `0x0c0e03e0` first uses ring index 0 as [previously described](xip-spatial-delay-rings.md#first-ring-write-wrap-and-effect-on-the-mix). It then processes pairs **(1,2)** and **(3,4)** at `0x0c0e05aa..0x0c0e06d0`. The two pair inputs advance from the **heads** of the second and third scratch buffers: `0x0c0e05b0/0x0c0e05b8` recover their base pointers, and `0x0c0e05f0/0x0c0e0668` load successive words. Unlike the prefilter, they do not start at the newly appended region. For the existing prefixes of 215 words and a 128-sample working block, these pair reads are entirely inside the retained prefixes.

| Pair | Input scale field and load | Mix scale field and load | Binary32 words after preset scaling |
|---|---|---|---|
| 1,2 | C+0x34 at `0x0c0e05ec` | C+0x38 at `0x0c0e0630` | `0x3ecccccc` and `0x3f000000` |
| 3,4 | C+0x3c at `0x0c0e0664` | C+0x40 at `0x0c0e06ac` | `0x3f028f5c` and `0x3e999999` |

These are the existing preset floats 40, 50, 51 and 30 multiplied by the constructor's binary32 percentage scale. In particular, the last result is **one representable step lower** than the directly stored `0x3e99999a` used for the subtractive prefilter mix. They are distinct operands, not two labels for the same word.

## Old-cell dependency and order

For one ordinary finite working sample, the paired code follows this order. A and B label the two separate ring descriptors. R32 is one binary32 rounding; FMA rounds the product plus addend once.

```text
pair(A, B, scratch, input_scale, mix_scale, mix):
    drive = R32(input_scale * scratch)
    a = *A.cursor
    b = *B.cursor
    *A.cursor = FMA(a, 0.5, drive)
    *B.cursor = R32(FMA(b, 0.5, a) - drive)
    step_each_cursor_back_one_word_and_wrap()
    delta = R32(R32(a - b) - drive)
    return FMA(mix_scale, delta, mix)
```

The first store in each pair uses just that ring's old value and the drive. The second uses the **old first** value, not its new store. The mix subtracts twice with separate rounding before its FMA. Both cursor updates subtract four bytes and add four times the length only on crossing below base, matching the first ring's descending traversal. For pair (3,4) the final delta's first subtraction can happen on either wrap branch at `0x0c0e05c2` or `0x0c0e06cc`; the second subtraction and final FMA join at `0x0c0e05d2..0x0c0e05da`.

For a synthetic working mix of 0.0625, feed 0.75 to the first pair and 0.625 to the second. Start their old cells at (0.25, −0.125) and (0.125, −0.375). With the table's exact scales, the first pair stores `0x3ed99999 0xbde66664` and leaves mix `0x3dccccce`. The second stores `0x3ec33333 0xbec33333` and leaves mix `0x3e1e147b`. Swapping the pair contributions gives `0x3e1e147c` instead. Neither fixture reaches hardware.

## Where the sixth descriptor stops

The caller forms the pointer for descriptor index 5 (C+0x16c) at `0x0c0df7de`, moves it to r8 at `0x0c0df808` and stacks it at caller SP+0x1c via `0x0c0df86a`. In the callee this corresponds to local SP+0x4c after saving registers and allocating locals. The complete bounded worker `[0x0c0e03e0,0x0c0e06d2)` never reads that slot, including as the second word of a paired load. The five active ring cursors above are therefore not evidence of a sixth step in this worker. The sixth descriptor still has a separate allocation and may have other consumers; this result does not label it unused globally.

## Verification

The preset words, instructions and constructor scale are already mapped. This pass adds no byte annotation or code root.

```sh
python3 analysis/verify_xip_spatial_delay_pair_mix.py unpacked.bin
```
