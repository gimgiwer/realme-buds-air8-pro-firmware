# Four-Lane Signed-16 Decimator: Exact Round Order and Two-Block Replay

English | [Русский](ram2-four-lane-decimator-replay.ru.md) · [Local rate and path selection](ram2-resample-recurrence.md) · [Stored filter prefixes](ram2-tail.md#iir-ratio-selection-and-four-coefficient-records) · [Mirrored preset records](ram2-mirrored-iir-resampler-presets.md)

Stock **1.1.0.90**. This follows the linked local mode-4 **32→16 kHz**, signed-16, four-lane path. The earlier analysis gave the direct-form-I recurrence algebraically; the four outputs of the unrolled kernel do **not** evaluate its five terms in the same order. The host examples below reconstruct exact float words and final PCM for two synthetic blocks, without executing the firmware or identifying any physical lanes.

## The mode-4 setup

The previously witnessed mode-4 factory supplies the four-section prefix at unpacked `[0x016cbc,0x016d28)`. Its three header words are **0, 0, 4**, and its four ordinary section tags are all 1. The initializer at `0x0c0e1a34..0x0c0e1a4a` multiplies the header gain word by the existing binary32 0.05, passes it through the [upper-RAM gain approximation](xip-deq-setup-envelope-coefficients.md), and stores the result at context +`0x14`. The zero gain word gives **`0x3f800000`** for this configuration, not zero amplitude. The widening loop at `0x0c0e1c3e..0x0c0e1c58` converts each signed halfword to binary32 before applying that scale.

Each of the four interleaved lanes has four separate sections. Each section starts with four zeros and loads coefficients in **[b0,b1,b2,−a1,−a2]** order. The call at `0x0c0e1cc6` passes the lane count as stride; for four lanes the upper-RAM helper advances by **16 bytes** per float sample of one lane. Its full groups of four are **four times on the same lane**, not four different lanes.

## One multiply, four fused operations per output

For the ordinary 480-group block there are **120 temporal quartets per lane in each section**. In the table **B0, B1, B2, A1, A2** stand for b0·x, b1·x1, b2·x2, (−a1)·y1, (−a2)·y2. The first term is a separately rounded binary32 product; the next four are fused onto it in sequence. x1/y1 are the most recent histories. The fresh output of one position is already the y1 history of the next, even within a quartet.

| Temporal phase | Ordered terms | Instruction witness |
| ---: | --- | --- |
| 0 | A2, B2, B1, A1, B0 | `0x0035d64e..0x0035d66e` |
| 1 | A2, B2, B1, B0, A1 | `0x0035d662..0x0035d68a` |
| 2 | B1, B0, B2, A2, A1 | `0x0035d696..0x0035d6ae` |
| 3 | B1, B0, B2, A2, A1 | `0x0035d6ba..0x0035d6d4` |

At `0x0035d752..0x0035d760` the saved order is **[last x, penultimate x, last y, penultimate y]**. Within the block the next section reloads the just-filtered buffer at `0x0035d772`, and the saved state belongs only to its own lane and section. No tail arithmetic is needed for N=480. After filtering all 1,920 samples, `0x0c0e1c94..0x0c0e1ca8` rounds nearest with ties away, converts to signed integer and saturates to signed16. RAM2 then compacts full four-lane groups at `0x002c2ea2..0x002c2f0e`, advancing the source by eight halfwords and the destination by four. Thus group j of the output takes already quantized group 2j, not four arbitrary samples.

## Two synthetic blocks

Use global input groups g=0..959 and l=0..3. The second block uses g=480..959 and starts with the first block's histories. Only the initial block starts from zeros. The reproducible synthetic input is:

```text
pcm[g,l] = 16*((23*g + 41*l) % 512 - 256)
           + (1500*(l+1) if g%113 == 0 else 0)
```

Each output block has 240 groups, hence **960 signed halfwords / 1,920 bytes**. The checksums use little-endian halfword packing in group order.

| Output | First four halfwords | SHA-256 |
| --- | --- | --- |
| Block 1, zero initial history | [-64, -11, 42, 96] | `212b57ca4300259d2fb56af77d6d2079b71f5c2e3d2df7caf520e3aa72b6d672` |
| Block 2, state carried | [344, -228, 1361, 1898] | `7fd0572086fcc02dbeab79602b6d337daced7cd8c7d63ff5696df3bf9d77e4ae` |
| Block 2, artificial reset before processing | checked by verifier | `c644747bf6d6c50a0be99684f4cd7b660fbb4a1798c2b4a296d87e8d5a5232ad` |

The artificial reset changes **289 of 960** block-2 halfwords. Using phase 0's arithmetic for *every* sample changes **1,668 of 1,920** block-1 binary32 outputs before quantization, but none of the final block-1 halfwords for this fixture. For example, interleaved float index 4 is **`0xc3c3b902`** with the real schedule and **`0xc3c3b901`** with the single-order alternative. A matching PCM checksum alone thus cannot establish the accumulation order.

No new file spans or code roots. The [verifier](../analysis/verify_ram2_four_lane_decimator_replay.py) checks all four stored coefficient rows, the direct instructions, both PCM blocks and the carried state. It only computes the finite synthetic replay on the host.

```sh
python3 analysis/verify_ram2_four_lane_decimator_replay.py unpacked.bin
```
