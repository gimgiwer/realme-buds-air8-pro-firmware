# Main upper RAM: spatial FIR coefficient order and full-block arithmetic

English | [Русский](upper-ram-spatial-fir-block.ru.md) · [Spatial PCM chain](spatial-audio.md) · [Stored coefficient slices](init-data-map.md#spatial-data-and-small-state-fields) · [Other upper-RAM filters](upper-ram-audio.md)

The local spatial FIR in stock **1.1.0.90** reverses each supplied 64-word coefficient slice when installing it. A full 128-sample block then filters with groups of eight taps and keeps the last 63 **unfiltered input** words for the next block. This analysis covers the ordinary numerical branch, not the later delay/mix worker, a spatial mode selection on a device, or its measured effect.

See also: [Spatial PCM: high-rate filtering and decimation](xip-spatial-high-rate-decimation.md).

## Bank selection and exact direction of installation

At `0x0c0df194` and `0x0c0df196` the selector reads the bases of bank B and bank A respectively. It shifts the effective index by 10 and adds the resulting byte offset to each base before the copy at `0x0c0df1a6`. The [existing preset trace](spatial-audio.md) proves index 1 with the initial extra index zero. Under the one-lane branch, local selector +`0x74` chooses bank A when zero and bank B otherwise. The host fixture below conditions on the former and uses only the already verified 256-byte stock slice at `0x23f2f0`.

Under either one-lane choice the source predecrements by four and the destination displacement increases by four, as shown by `0x0c0e0882..0x0c0e088e` and `0x0c0e08a0..0x0c0e08ac`. The paired installer also reverses both slices, with source loads at `0x0c0e08c6` and `0x0c0e08ce`. Installation is byte-preserving per word but not contiguous-order copying: internal coefficient `W[j] = stored[63-j]`. For the selected A fixture, the source endpoints are `0xbbd1c71d` and `0xbcb2a42d`, so these become the last and first internal words, respectively. Neither working-array order nor lane number identifies a physical channel.

## Full-block call and history

The initializer call at `0x0c0e0734` passes tap count 64, the working coefficient pointer, the state buffer and block length. The regular one-lane full-block caller at `0x0c0df858..0x0c0df864` passes count 128; `0x0c0e082c` invokes the FIR in place on the wrapper’s scratch buffer. The wrapper has separate input and output gain multiplications at `0x0c0e080c` and `0x0c0e0840`. The fixture starts **after** the first and ends **before** the second.

The init at `0x0035df14` clears `4 × (64+128−1) = 764` bytes of state for these dimensions. In the processor at `0x0035db04`, the first 63 words are history; the new samples occupy the following 128. The worker appends eight input words at a time before storing their eight outputs, so an in-place output does not overwrite what the FIR later retains. With count 128 there is no scalar output tail: the branch at `0x0035de1e` jumps directly to `0x0035de66`. The history loop then copies the 63 words from combined input positions 128–190 down to positions 0–62. They are the current block’s input positions 65–127, not the filtered outputs or the first 63 input positions.

## Why a scalar FIR is not word-for-word equivalent

At `0x0035dc04..0x0035dd46` the worker computes eight outputs in parallel. For each output and each group of eight taps, it starts with the **rounded product at tap 1 of that group**, accumulates local tap 0 by FMA, then taps 2 through 7 in order. At `0x0035dd4e..0x0035dd6a` the eight partial results are merged into their respective output accumulators with **separate rounded additions**, one for each output. Subsequent tap groups repeat this schedule. Compared with the scalar output remainder at `0x0035de42..0x0035de56`, the mathematical dot product is the same but not the intermediate rounding.

```text
# RN is binary32 rounding; FMA is one fused binary32 operation.
W = reverse_64_words(stored)
X = saved_unfiltered_63 + received_128
for n in 0 .. 127:
    y = +0.0
    for a in 0, 8, 16, 24, 32, 40, 48, 56:
        t = RN(W[a+1] * X[n+a+1])
        t = FMA(W[a], X[n+a], t)
        for k in a+2 .. a+7:
            t = FMA(W[k], X[n+k], t)
        y = RN(y + t)
    out[n] = y
saved_unfiltered_63 = X[128:191]
```

The eight simultaneous stores at `0x0035ddc8..0x0035dde4` write those accumulators to natural output positions, with no lane permutation. The checker verifies each accumulator’s coefficient/input pair and dependency order across all eight tap groups from the instructions. It also checks the actual ascending destination stores.

## Two ordinary host blocks

The synthetic FIR input is `(((31*i+9) mod 73)-36)/64` for i=0..255, split into two blocks with initially zero history. The checker fingerprints both complete outputs and both raw-input history copies. The following words illustrate why order and carry matter:

| Block / output index | Native operation order | Scalar ascending FMA | Cleared instead of retained history |
| --- | --- | --- | --- |
| First / 8 | `0xbbbaa12c` | `0xbbbaa130` | `0xbbbaa12c` |
| Second / 0 | `0xbf6d2ce6` | `0xbf6d2ce6` | `0x38d1c71d` |
| Second / 63 | `0x3e03e67a` | `0x3e03e679` | `0x3e03e67a` |

Against the native host arithmetic, the scalar order changes 79 and 96 words in the first and second blocks. Forgetting to reverse the coefficient slice changes all 128 words in each. Resetting history before the second block changes exactly its first 63 words; the rest have no reads from the previous block. These are synthetic inputs and not observations of the feature on an earbud.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x0c7250,0x0c7258)` | Two spatial FIR bank bases, B then A. |
| `[0x19dadc,0x19dae0)` | Thumb destination `0x0035df15` for the FIR initializer. |
| `[0x19e48c,0x19e490)` | Thumb destination `0x0035db05` for the FIR worker. |

The [checker](../analysis/verify_upper_ram_spatial_fir_block.py) pins the stock image, 16 newly classified pointer bytes, the reversed install and exact real arithmetic schedule for the full block. It reuses the already typed coefficient slice, assumes no measured playback, and adds no roots.

```sh
python3 -B analysis/verify_upper_ram_spatial_fir_block.py unpacked.bin
```
