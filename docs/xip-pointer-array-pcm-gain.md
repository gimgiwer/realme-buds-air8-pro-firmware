# Pointer-array PCM gain: one gain step per position

English | [Русский](xip-pointer-array-pcm-gain.ru.md) · [Packed software gain route](xip-playback-software-gain-route.md) · [Gain curves](xip-pcm-gain-curves.md) · [Auxiliary fade completion](xip-aux-pcm-fade-completion.md)

Stock **1.1.0.90** has a pointer-array form of the local PCM gain worker. It advances the gain **once per sample position**, then uses that gain for every lane at that position. The store converts toward zero, separately from the rounding used by the gain curve. This is a local buffer layout and arithmetic result, not a physical channel assignment or a negotiated playback format.

## Pointer setup in the two wrappers

A nonzero stream layout byte +`0x1b` in the primary wrapper `0x0c1a407c` or the [auxiliary wrapper](xip-aux-pcm-fade-completion.md) `0x0c1a41a8` selects the pointer-array path. On that path each reads the lane count L from the stream record and calculates an integer quotient `Q = length_arg / L`. The table entries produced at `0x0c1a40ce..0x0c1a40da` and `0x0c1a41fc..0x0c1a4206` are `base + 2 * Q * lane` for lane indices from zero through L−1. This is the actual address calculation: the logical worker length is Q, while the distance between lane pointers is twice Q.

Both wrappers pass the same pointer table as input and output and Q as the length for each lane. The primary call at `0x0c1a40ee` uses stream handle +`0x14`; the auxiliary call at `0x0c1a421e` uses +`0x20`. Both reach `0x0c0e0f2c`. That worker reads its own lane count from its **gain record** at +`0x34`, not from the wrapper's stream record. The examples below use matching lane counts.

## Sample order, conversion and store

The worker can latch a changed gain target or timing at `0x0c0e0f8e..0x0c0e0fb8` before touching the output. The outer loop uses the width at gain-record +`0x28` and rounds the lane byte length down to a whole sample. The inner loop traverses lane pointers at the current sample offset. Both width branches invoke the shared gain updater before the inner loop.

| Width selector | Positions per lane | Gain update and inner load/store |
| --- | ---: | --- |
| 16 | `Q >> 1` | `0x0c0e1046`; signed halfword at `0x0c0e1060`, low halfword store at `0x0c0e107e`. |
| 24 or 32 | `Q >> 2` | `0x0c0e0fea`; signed word at `0x0c0e1006..0x0c0e100a`, word store at `0x0c0e1020`. |

For finite samples whose scaled values fit the destination, the loop is:

```text
for position in complete_sample_positions_per_lane:
    G = advance_gain_once()
    for lane in gain_record_lane_count:
        x = signed_load(source[lane] + position * storage_bytes)
        y = trunc_i32(RN32(RN32(x) * G))
        store_low_width(destination[lane] + position * storage_bytes, y)
```

Here `RN32` rounds one step to binary32. The conversions at `0x0c0e1072` and `0x0c0e1012` round toward zero. There is no separate saturation in either inner store. The common gain is not recalculated per lane, although the loop reloads it between lanes.

## Host fixtures

Use a mode-0 start gain of 0.5, target 1 and four configured steps. The first three positions use **[0.5, 0.625, 0.75]** for both lanes. The synthetic length arguments 12 for width 16 and 24 for width 24 produce three positions per lane. These examples supply ordinary, separate lane spans with the pointer stride above.

| Width | Input lane 0 | Input lane 1 | Output lane 0 | Output lane 1 |
| ---: | --- | --- | --- | --- |
| 16 | [−7, 7, 10] | [9, −11, 15] | [−3, 4, 7] | [4, −6, 11] |
| 24 | [−131071, 131073, 100003] | [200001, −199999, 530001] | [−65535, 81920, 75002] | [100000, −124999, 397500] |

Advancing per lane instead would give 5 rather than 4 for lane 1's first halfword. Neither example requires a device, assumes when a target is reached, or establishes a physical planar recording mode.

## Checked file span

The [checker](../analysis/verify_xip_pointer_array_pcm_gain.py) verifies the pinned stock image, existing wrapper and numerical witnesses and the four bytes at `[0x0c9098,0x0c909c)`, the gain-record bank pointer used by this worker. Previously typed wrapper pointers are reused. No new walker roots or firmware execution.

```sh
python3 -B analysis/verify_xip_pointer_array_pcm_gain.py unpacked.bin
```
