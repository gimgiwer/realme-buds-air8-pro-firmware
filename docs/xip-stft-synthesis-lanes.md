# Main XIP: per-lane inverse STFT and overlap-add

English | [Русский](xip-stft-synthesis-lanes.ru.md) · [Voice module registry](voice-module-registry.md) · [Shared STFT and window](xip-local-audio-math.md)

Static evidence for stock firmware **1.1.0.90**. Spans are half-open offsets in the unpacked image. Main XIP instruction addresses use base `0x0c018000`; its read-only data view uses base `0x2c018000`. The real FFT implementation uses Main CP's instruction view. No firmware or device was run.

## Descriptor and lane pairing

The setup record for module `0x010010` at file `0x206ec0` points to `0x2c21f100`. The first two words at file `0x207100` are the odd Thumb pointers `0x0c1086ed` (create) and `0x0c108771` (process). The constructor loads the NUL-terminated label `t2f_ctl` at `0x0c1086f4`; the name alone does not establish transform direction. The call through the inverse FFT callback does.

The constructor at `0x0c1086ec` builds **K** lanes when the two working u16 counts in the setup record (**+0x12** and **+0x14**) are equal. It stores a pointer list at object **+0x08**, the shared transform at **+0x0c** from parent **+0x34**, and K at **+0x10**. Each list entry has its own persistent sample buffer from `0x0c108468`. The constructor passes the parent halfwords **+0x48** and **+0x4a** as the hop **H** and the private buffer length **N**, respectively. The parent starts at the outer object **+0x04**, so these are the outer fields **+0x4c** and **+0x4e**, written at `0x0c107cde..0x0c107ce2`. In the nominal setup a hop of **240** takes the branch at `0x0c107cc2` and stores **512** as N, not **2H=480**. The private allocator reserves **N × (format >> 8)** bytes, though the ordinary overlap loop uses only the first **2H** real words. It takes the work format from the first route entry's halfword **+0x06**, but this pass does not assign physical routes or infer which lane is active.

The process at `0x0c108770` pairs input descriptor **i** with output descriptor **K+i** for **0 ≤ i < K**. It passes both descriptors starting at **+0x08** to the per-lane helper at `0x0c10879e` → `0x0c1085ac`, together with the shared transform and that lane's state pointer. This helper takes the ordinary inverse path when the state and input mark **0x0804** (complex pairs of binary32 words) and output marks **0x0403** (real binary32). The common transform owns shared scratch, not the history for every lane. The wrapper advances through the lanes and returns zero; this return is not a measurement of output quality or proof of a physical input.

## Inverse packing and normalization

The inverse dispatch at `0x0c108448` uses the transform's **+0x08** method, installed by the FFT factory with pointer `0x002042cd`. The CP adapter at `0x002042cc` forms the packed real-FFT input from **N/2+1** complex frequency bins for even transform length **N**. It stores real DC and real Nyquist first, ignores their imaginary words, and packs each interior bin as **(real, −imaginary)** at `0x002042fe..0x0020431c`. For example, the synthetic bins **[(8, 9), (3, 2), (4, 7)]** for **N=4** pack to **[8, 4, 3, −2]**. This example tests representation only, not a supported FFT length.

The adapter invokes the inverse kernel via `0x0020432c` with flag **−1** and then explicitly multiplies **N** real results by **2/N** at `0x00204330..0x00204354` before storing them in the common scratch descriptor. This scale is a separate instruction-level step; it does not assert an overall normalization for every implementation of the underlying FFT.

## Window, history and output

At `0x0c1085f8` the helper uses an overlap-safe copy to move the **H** retained words from the lane buffer's second half to its first. The shift follows the inverse computation and precedes the [shared window callback](xip-local-audio-math.md#window-generation-and-use) at `0x0c108602`. With **x** the new inverse-result samples, **w** the stored periodic square-root Hann window of length **2H**, and **tail** the previous retained half, the two halves become:

```text
for j in [0, H):
    out[j]  = fmaf(w[j], x[j], tail[j])
    tail[j] = f32(w[H + j] * x[H + j])
```

The first store in `0x0c1089fc..0x0c108a0a` is fused multiply-add with existing history; the second is a plain binary32 multiplication, replacing old history rather than adding to it. The caller copies only the first **H** words to output at `0x0c108614`; the second half remains with that lane. For synthetic weights **(0, 0.5, 1, 0.5)**, inverse samples **(2, 4, 6, 8)** and retained half **(10, 20)**, output is **(10, 22)** and the new retained half is **(6, 4)**. These artificial weights only demonstrate the update rule.

The existing nominal call setup gives **H=240** and **N=512**. The overlap uses the first **480** inverse samples; the remaining **32** inverse scratch values are not copied as an additional output hop. This is static block accounting, not an observed latency or acoustic result.

## Code and data spans

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| `[0x19d6bc, 0x19d6c0)` | 4 | Odd pointer `0x002b3019`, loaded by the shift veneer at `0x0c1b56b2`. |
| `[0x1a99bd, 0x1a99c5)` | 8 | `t2f_ctl` and terminating NUL, loaded through data reference `0x2c1c19bd`. |
| `[0x207100, 0x207108)` | 8 | Leading create/process pair; neither neighboring bytes nor route data are claimed. |

The checker verifies **20 newly typed bytes** and the previously linked call/return paths. It checks the stock hash and two small synthetic arithmetic examples without executing firmware.

```sh
python3 analysis/verify_xip_stft_synthesis_lanes.py unpacked.bin
```
