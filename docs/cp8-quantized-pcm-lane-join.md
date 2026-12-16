# CP slot 8: joining quantized sample lanes to PCM packing

English | [Русский](cp8-quantized-pcm-lane-join.ru.md) · [Overlap and quantization](cp8-quantized-overlap-replay.md) · [Local PCM packing](cp8-pcm-output-layout.md) · [Quantizer setup](cp8-local-audio-math.md)

The ordinary CP8 path in stock **1.1.0.90** writes quantized 32-bit sample words into the same contiguous planes read by the output packer. A packing selector of 32 asks the checked initializer to use the **24-bit** quantizer, then stores those words shifted left by eight. This does not infer a rate, a negotiated mode or any property of the upstream signal.

See also: [LHDC v5: separate lane histories for overlap](cp8-overlap-lane-history.md).

See also: [LHDC v5: preparation of the PCM staging buffer](cp8-pcm-staging-prefill.md).

## A shared sample count and the two plane addresses

The utility passes its workspace pointer from context +`0x28` at `0x002062da` to the count getter (`0x002062dc` → `0x00205ea4`). That getter loads workspace slot 5 at `0x00205eb0` and reads its +`0x24` word at `0x00205eb6`. The caller saves the result in utility context +`0x30` at `0x0020630a`. Call this count P.

The later utility call `0x0020660c..0x00206612` passes the same workspace in r3 and the staging base S in r1. The callee reads slot 5 at `0x00205f3e` and its +`0x24` count at `0x00205f78`. It initializes the lane cursor to S and saves the plane stride 4P at `0x00205f9c..0x00205fa2`, then increments the cursor by that amount at `0x002060b6..0x002060b8`. At `0x002060a2..0x002060a6` it passes each lane destination in r3. The worker saves that pointer at `0x00204a86` and uses it for the quantized stores at `0x00205904` and `0x002059e6`. Its sample count at `0x002058da` is the same slot-5 field.

The packer reloads the cached P at `0x002066aa` and builds its plane list starting from S at `0x002066b4`, again with a 4P stride. Thus the checked ordinary path with its initialized count unchanged joins producer and consumer at S and S+4P. This does not extrapolate to reconfiguration or failure branches. The plane labels A and B in this report are local ordering labels only.

## Format at setup versus final storage

At `0x00206276..0x00206284` the utility loads the packing width and substitutes 24 for 32 in the function argument only. The setup at `0x00205e0e` retains that value in r8 and passes it in r3 at `0x00205e80..0x00205e8c`. The quantizer initializer holds it in r7 starting at `0x002047b8`, and constructs its shift, bias and signed bounds. Later the packer still reads the original packing width. In the 32-selector case it uses the low word of the left shift at `0x00206b3c` or `0x00206c22..0x00206c2c`.

| Local packing selector | Quantizer width B | Stored representation |
| ---: | ---: | --- |
| 16 | 16 | Signed16 value emitted as two low bytes. |
| 24 | 24 | Sign-extended signed24 value stored as a four-byte word. |
| 32 | 24 | Same signed24 integer, multiplied by 256 and stored as a four-byte signed word. |

For a signed work sample s, the local quantizer adds `2^(30-B)` in a 32-bit word, applies an arithmetic right shift by `31-B`, then clips to the signed B-bit range. The host fixtures keep the addition in signed range. The 32-selector representation preserves the full signed24 result: arithmetically shifting the emitted signed word right by eight returns that result exactly. It is not equivalent to quantizing to 16 bits and shifting that integer left by 16. For example, s=64 gives **0** on the 16 path, **1** on the 24 path and **256** on the 32 path, while s=−65 gives **0**, **−1** and **−256**. At the positive and negative signed24 saturation endpoints, the 32 words are `0x7fffff00` and `0x80000000`.

## Finite host controls

The checker starts at the output of the synthesizer with two independent signed32 arrays. It covers the boundary examples and both clips, initializes no native signal source, and assembles the emitted bytes in an independent integer model. At P=240, it hashes all six combinations of 16/24/32 storage and one-lane or two-lane interleaved output. For two lanes that is 960 bytes on the 16 path and 1,920 on either word path. The planar form is also compared directly.

| Samples per plane P | Changed 32-selector words if quantized to 16 and widened instead, across both lanes |
| ---: | ---: |
| 240 | 419 / 480 |
| 480 | 830 / 960 |
| 960 | 1,657 / 1,920 |

The [checker](../analysis/verify_cp8_quantized_pcm_lane_join.py) pins the stock image, count and pointer edges, and compares the reference quantization and emitted bytes for these finite synthetic arrays. It adds no data annotations or code roots and does not execute firmware or use a device.

```sh
python3 -B analysis/verify_cp8_quantized_pcm_lane_join.py unpacked.bin
```
