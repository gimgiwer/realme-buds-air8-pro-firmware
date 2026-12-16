# Synthetic dynamic-EQ output in signed 16-bit and 24-bit PCM

[Русская версия](deq-synthetic-pcm-output.ru.md)

This offline stock 1.1.0.90 check extends the [synthetic dynamic-EQ float chain](deq-synthetic-numeric-chain.md) through the [known dry/wet blend](ram2-playback-dynamic-eq-blend.md), ties-away rounding and signed saturation. It reconstructs two finite outputs from the same normalized mono input. It does not execute firmware, operate a device, measure audio, or claim that a real session selects either format, rate, frame or EQ state.

## Why both branches apply to the fixture

The worker checks that the signed count divided by channel count matches the configured `N`, reads format at `C+0xc`, and checks the active field at `C+0x2a0` for each selected format (`0x0c0de81c..0x0c0de844`, `0x0c0deb90..0x0c0deb96`). This fixture assumes one channel, count `N=240`, active value 1 and format `0x10` or `0x18`, not that the configuration is selected on hardware. Reuse the old-gain-9 synthetic band of the float chain and the same original integer sequence.

For format `0x10`, store the sequence as signed halfwords. For `0x18`, multiply the original integer sequence by 256 and represent each value as a signed 32-bit word containing the equivalent 24-bit sample. Separate paths in the [band analyzer](upper-ram-deq-band-analysis.md) scale these integers by `2^-15` and `2^-23` respectively, so their normalized inputs, analysis histories and type-8 coefficients are exactly equal for this fixture. The input to the output biquad is in integer-sample units rather than normalized units: the 24-bit float scratch is exactly 256 times the 16-bit float scratch here, before final conversion (`0x0c0dea16..0x0c0dea1c`, `0x0c0ded50..0x0c0ded56`).

## Ramp, rounding and output words

Start the selected weight at 0 and keep blend target 1. The step `RN32(f(0x3dcccccd)/240)` has word `0x39da740e`. On each sample, the worker increments the weight, caps it at the target, multiplies the wet sample by the updated weight, then fuses the dry product and that rounded wet term. `VRINTA` rounds ties away before conversion and `SSAT` clips to the selected signed width (`0x0c0dea68..0x0c0dea78`, `0x0c0deda2..0x0c0dedb2`). The final weight word is `0x3dccccc2` in both runs. No duration in milliseconds is inferred.

| Format | First four PCM samples | Last four PCM samples |
| --- | --- | --- |
| Signed 16-bit | `−1021, −995, −931, −829` | `−477, 317, −897, −22` |
| Signed 24-bit in a word | `−261381, −254736, −238346, −212220` | `−122189, 81253, −229575, −5687` |

The 240 signed-16 samples hashed as little-endian halfwords give `aea78b7a0e82389e62f0ba09819a250b0f7f314e1a92e091409235c6a1392195`. The 240 signed-24 samples hashed as little-endian signed 32-bit words give `600c23978eca67d595f801857665dcbedbd74284774e3e9fec7155804e8df16a`. In 239 of 240 positions the 24-bit result is **not** 256 times the 16-bit result: independent rounding happens after blending in each representation. In separate isolated conversion examples, exact ±0.5 results round to ±1, and positive and negative values outside either valid range clip to the corresponding signed limit.

## Release does not end the current sample loop

Both format loops write the current PCM sample first; if the two fixed weight words are strictly below the step, they clear the active flag at `0x0c0dea9c` or `0x0c0dedd6`. The next instructions at `0x0c0deaa0` and `0x0c0dedda` increment and compare the sample index, not the active flag. The remaining samples in the entered loop still go through the local blend. The end-of-channel path also tests the channel count (`0x0c0dead6..0x0c0deae4`, `0x0c0dee22..0x0c0dee30`); the active-field test belongs to a new worker entry.

An isolated four-word control uses target 0, selected weight `2*S`, other weight 0, dry `[0,0,123,−234]` and wet `[40,40,40,40]`. At the first sample, the updated weight equals `S`, so the strict release test does not clear active. The second sample clears it and the loop still makes four stores: `[1,0,123,−234]`. Holding the other weight at exactly `S` prevents the clear. This verifies branch ordering only, not a measured release duration.

No new file spans or code roots are needed. Reproduce the pinned image checks and both synthetic outputs with Capstone 5:

```sh
python3 analysis/verify_deq_synthetic_pcm_output.py /path/to/unpacked.bin
```
