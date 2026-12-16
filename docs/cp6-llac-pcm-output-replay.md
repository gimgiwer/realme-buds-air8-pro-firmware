# CP6 LLAC: from separate synthesis planes to interleaved PCM bytes

English | [Русский](cp6-llac-pcm-output-replay.ru.md) · [Real transform](cp6-generated-rotation-replay.md) · [Synthetic window/history replay](cp6-window-history-composition.md) · [Local packing](cp6-local-sample-staging.md)

Stock **1.1.0.90** CP6 fills separate planes of 32-bit PCM work words, then interleaves them. This connects the independently checked transform, history, quantizer and packing steps for nominal lengths 220 and 240. The replay uses **synthetic effective window weights** only, and does not infer a native window value, physical channel assignment or negotiated output format.

## Exact output pointer bridge

The local wrapper reads its staging state through the pointer loaded at `0x00209a74`. It forms a staging base at state +`0x144c`, clears 1,920 bytes, then passes that staging base in r1 at `0x00209dae..0x00209db0`. The callee retains the original base at `0x00208aae`. It constructs a pointer list on its stack at +`0x1c` (`0x00208b98..0x00208ba8`), with each successive pointer advanced by four times its local plane count.

The list is passed at `0x00208bca..0x00208bcc`. In the ordinary two-plane route, the two calls at `0x00201048` and `0x0020109e` forward the first and second pointers in r3 to the channel worker. The worker saves that destination at `0x00200b9a` and uses it to write the converted full words. This is separate from the channel's floating synthesis output at +`0x7f0` and its saved history at +`0xbb0`.

The packer reads the same staging base, takes its **own** plane count from state +`0x1444`, and starts plane B at the base plus four times that count (`0x00209e18..0x00209e22`). The replay supplies matching counts N on both sides. The fixed 1,920-byte prefill is neither a count of the words written by every path nor the returned output byte count.

## Conversion, then packing

The [integer conversion](cp6-synthesis-state.md) branches on exactly 16 at `0x00200c04..0x00200c08`. It clips the finite synthesized input to [−32,768, 32,767] and rounds toward zero: directly for selector 16, or with a factor of 256 for the other branch. All stores here still write full words. The following packing stage does **not** clip or convert again:

```text
if selector == 16:
    store low16(A[i]), then low16(B[i]), for i=0..N-1
else:
    store full32(A[i]), then full32(B[i]), for i=0..N-1
```

The stores are little-endian. The halfword loop begins at `0x00209ec2`; the full-word loop begins at `0x00209e3a`. For N=220 the respective sizes are 880 and 1,760 bytes; for N=240 they are 960 and 1,920. A and B label the local order, not left and right.

## Two synthetic blocks per plane

The verifier carries each plane's own floating-point history between two blocks, using the [previously checked synthetic weight rule](cp6-window-history-composition.md). The first block has a single impulse per plane. The second uses two distinct finite mixed arrays; this produces both positive and negative clipping in the fixture. The verifier compares every packed byte with independent indexed little-endian writes and pins the resulting two-block digests.

| N | Block | First packed pair, selector 16 | First packed pair, full-word selector |
| ---: | --- | --- | --- |
| 220 | A | (−1445, 2714) | (−370013, 695033) |
| 220 | B | (−2057, 12635) | (−526739, 3234621) |
| 240 | A | (951, 1797) | (243524, 460180) |
| 240 | B | (−2473, 7093) | (−633113, 1815975) |

Converting to an integer first and then widening is a different calculation: 1.5 becomes 384 in the scaled branch, not 256. With the full-word branch, that wrong ordering changes 439/435 words for N=220 and 479/477 for N=240 (blocks A/B). Separately, a direct ideal DCT-IV reference with the same synthetic windows and independently carried history matches all selector-16 words and differs by at most two work-word units for the full-word selector on these blocks. Neither comparison is an audio measurement.

## Checked file spans

The [checker](../analysis/verify_cp6_llac_pcm_output_replay.py) pins the stock image, direct pointer witnesses and packed results. The only new typed bytes are `[0x036310,0x036314)`: the state pointer `0x2014b464` loaded at `0x00209a74` and used to reach the staging area. No new code roots; the verifier does not run firmware or interpret the native stored window values.

```sh
python3 -B analysis/verify_cp6_llac_pcm_output_replay.py unpacked.bin
```
