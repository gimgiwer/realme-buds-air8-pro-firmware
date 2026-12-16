# Checking the dynamic-EQ arithmetic chain on a synthetic frame

[Русская версия](deq-synthetic-numeric-chain.ru.md)

This offline check joins the stock 1.1.0.90 arithmetic from signed PCM input through band analysis, smoothing, construction of a type-8 row, and the float output biquad. It uses a synthetic **one-channel, one-band** context and stops at the float scratch after filtering, before dry/wet blending, PCM rounding or saturation. It does not execute firmware or establish which configuration, sample rate, frame size or filter is active on hardware.

See also: [Dynamic EQ to signed 16-bit and 24-bit PCM](deq-synthetic-pcm-output.md).

## Join points

| Step | Local input and output | Static witness |
| --- | --- | --- |
| [Band analysis](upper-ram-deq-band-analysis.md) | Refill the scratch from signed PCM16, scale by `2^-15`, update `[D2,D1,last]`, then take the fused per-sample mean of absolute values. | `0x0c0dec14`, `0x0c0dec36..0x0c0dec42` |
| Channel-level input | Add the two analysis rows and multiply by `RN32((C+0x2c scale)/channels)`. In the synthetic mono case the second row is untouched after the scratch clear. | `0x0c0deb98..0x0c0debaa`, `0x0c0dee4a..0x0c0dee76` |
| [Setup and gain update](xip-deq-setup-envelope-coefficients.md) | Form sample factors, overwrite them with frame `kA,kB`; then choose `kA` only when old gain exceeds target. The separate [second update](xip-dynamic-eq-gain-update.md) writes the value the builder reads. | `0x0c0de3ee..0x0c0de406`, `0x0c0de45c..0x0c0de556`, `0x0c0dee82..0x0c0deeaa` |
| [Type-8 builder](xip-type8-eq-coefficients.md) | Read the second update at `C+0x254` for the one band. Install the five normalized words `[b0,b1,b2,−a1,−a2]`. This fixture's angle uses quadrant 1 of the common reducer. | `0x0c0dec88..0x0c0decdc` |
| [Output biquad](upper-ram-deq-output-biquad.md) | Refill float scratch from **original PCM**, this time in signed word amplitude units times the `C+0x30` scale, not from analysis output. Filter in place with a separate four-word history. | `0x0c0ded2c..0x0c0ded40`, `0x0c0ded50..0x0c0ded56` |

## Fixture and exact carry-through

Use `Fs=48000`, `N=240`, and signed input `((19*i*i+7*i+3) mod 2049)-1024` for `i=0..239`. The synthetic analyzer coefficients `[a1,a2,b0,b1,b2]` are `[-0.25,0.125,0.5,0.25,-0.125]`; its three state words and the output filter's four history words begin at zero. Use previous level `1/256`, previous builder value `0.25`, builder scale `1.5`, and synthetic builder frequency `8000`, `Q=0.75`. The header fields, base gain `10`, threshold `−50` and setup pair `20,200` come from the already mapped preset. This deliberately does **not** substitute a preset analyzer or claim a stock 8000 Hz band.

The common analysis mean is `0x3c1b33ff`. The analysis-side header scale `0x3fc88a80` gives the combined analysis input `0x3c73292e`; the second header scale `0x3f800000` is reserved for output scratch. The finalized frame weights are `kA=0x3f139c80` and `kB=0x3f722f80`. For both histories the target is `0x40ee4fa2`, between the two tested old gains. The gain-history result is neither the builder input nor a direct audio multiplier.

| Old gain | Selected frame weight | New gain word | Builder input word | First float output word |
| ---: | --- | --- | --- | --- |
| 9 | A | `0x41057b24` | `0x3f868ab2` | `0xc48566dc` |
| 5 | B | `0x40a439d3` | `0x3f2a74f5` | `0xc48340f7` |

The checker compares all 240 output words as a SHA-256 over little-endian binary32, and pins the first and last four words and the final input/output history separately. The 9-case scratch hash is `2f82643c0f4d2df0dcc14b4aa4eabb35c90af301f4d9906e6246b6809fa8c38e`; the 5-case hash is `8dcf5178e92f91f99249d47917fd9c247aafbf2e872d741366b8cd8c45c11de3`. A negative control uses the *preliminary sample factors* instead of the frame weights. It changes the 9-case gain to `0x410ff176` and the scratch hash to `cb7b64d53c586a53e4a8e422c537a14976278fae171ae2fc76f5636a95c429ba`. This rejects the shortcut of using the first exponential result directly.

No new file spans or code roots are needed. Reproduce the pinned component checks and the synthetic join with Capstone 5:

```sh
python3 analysis/verify_deq_synthetic_numeric_chain.py /path/to/unpacked.bin
```
