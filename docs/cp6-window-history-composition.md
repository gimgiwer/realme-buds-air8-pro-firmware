# CP6: window and saved history after the real transform

English | [Русский](cp6-window-history-composition.ru.md) · [Real transform replay](cp6-generated-rotation-replay.md) · [Stored table read bounds](cp6-coefficients.md) · [Synthesis state](cp6-synthesis-state.md)

Stock **1.1.0.90** CP6 uses the same five index walks after its two real transform sizes. For N=220 and N=240, these walks combine old history with the first 3N/4 output positions, write the final N/4 positions without history, and then replace 3N/4 history words. The two-block check below supplies **synthetic effective window weights**. It does not interpret the stored window words or establish native operating values.

See also: [LLAC: two output planes and final sample packing](cp6-llac-pcm-output-replay.md).

## Five exact walks

Let q=N/4, X be the N-word real transform result, Y the current output workspace, H the incoming 3q-word history and Hnext its replacement. W denotes **effective binary32 operands at the arithmetic stage**, in order of their corresponding word positions. Following the source and destination pointers from `0x002064d0` gives this shared geometry. For each row, j starts at zero and stops strictly before its row length.

| Destination | Length | Transform source | Effective weight position | Exact arithmetic |
| --- | ---: | --- | --- | --- |
| Y[j] | q | X[3q+j] | W[7q−1−j] | `FMA32(X,W,H[j])` |
| Y[q+j] | 2q | X[4q−1−j] | W[6q−1−j] | `FMA32(−X,W,H[q+j])` |
| Y[3q+j] | q | X[2q−1−j] | W[4q−1−j] | `−RN32(X*W)` |
| Hnext[j] | q | X[q−1−j] | W[3q−1−j] | `−RN32(X*W)` |
| Hnext[q+j] | 2q | X[j] | W[2q−1−j] | `−RN32(X*W)` |

`RN32` rounds one operation to binary32; `FMA32(X,W,H)` rounds the product plus H once. Each stage continues the preceding stage’s descending weight-address walk, so all 7q positions are visited once. These weights are neither the earlier trigonometric rotation arrays nor coefficients inferred from a mathematical window.

| Stage | N=220 vector start / scalar tail start | N=240 vector start |
| --- | --- | --- |
| Y first q | `0x0020677a` / `0x002067f0` | `0x00206514` |
| Y middle 2q | `0x00206852` / `0x002068d2` | `0x00206598` |
| Y last q | `0x00206910` / `0x00206976` | `0x00206618` |
| Hnext first q | `0x002069c2` / `0x00206a2a` | `0x00206684` |
| Hnext last 2q | `0x00206a70` / `0x00206ad6` | `0x002066ee` |

N=220 runs groups of four with counts 13, 27, 13, 13, 27, then the respective scalar tails 3, 2, 3, 3, 2. N=240 uses 15, 30, 15, 15, 30 four-word groups without tails. Both branches finish all Y stores before replacing H. For instance, the middle stage reads backward starting at X[4q−1], but reads and writes H/Y at q forward. The final q of Y reads X[q:2q] in reverse and does not read H at all.

## Host checks with two blocks

For an isolated cancellation test, let selected X have word `0x3f800001`, selected W word `0x3f3504f3`, and choose H as −W in the first stage or +W in the second. The fused results are `0x33b504f3` and `0xb3b504f3`; rounding the product before the first addition gives `0x33800000` instead.

For the joined check, both blocks use effective weights `W[i] = (((29*i+7)%17)+8)/32`. The first starts with zero history and a single nonzero input at N−1. The second uses a deterministic mixed input and the first block’s Hnext. The [generated rotation replay](cp6-generated-rotation-replay.md) provides X. An independent reference applies direct ideal DCT-IV, then separate vector slices and higher-precision products with the same artificial weights. The peaks measure host rounding differences in this synthetic experiment, not sound quality.

| N | Block 1 peak Y / Hnext difference | Block 2 peak Y / Hnext difference | Output words changed by dropping prior history in block 2 | Peak change from dropping history |
| ---: | ---: | ---: | ---: | ---: |
| 220 | 9.202e−9 / 7.596e−9 | 1.415e−6 / 1.073e−6 | 165 | 0.048541 |
| 240 | 6.879e−9 / 8.685e−9 | 2.400e−6 / 1.503e−6 | 180 | 0.046639 |

The no-history control leaves both the output suffix and outgoing Hnext unchanged. In these examples all 3q history-dependent output words change. That count is a property of the fixture, not a latency or a claim that every sample always changes.

The [checker](../analysis/verify_cp6_window_history_composition.py) pins the stock image, instruction anchors and four synthetic Y/Hnext fingerprints. The two already mapped half-open instruction-candidate ranges `[0x032ab6,0x032d16)` and `[0x032d1c,0x0330c4)` contain 1,544 bytes. No new byte ranges or code roots are claimed. What the device computes with native effective window weights remains unresolved by this check.

```sh
python3 -B analysis/verify_cp6_window_history_composition.py unpacked.bin
```
