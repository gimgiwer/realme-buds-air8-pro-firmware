# Sensor hub: FIR-LMS echo cancellation and transfer-function training

English | [Русский](sensor-aec.ru.md) · [Capture and CP routing](sensor-callbacks.md) · [FIR stages](sensor-fir.md) · [Call audio](call-audio.md)

In **1.1.0.90** the sensor-hub FIR-LMS path uses the same acoustic echo cancellation (AEC) core for two jobs. One call cleans a capture lane before event detection and queuing. The other trains two internal models for ANC mode selection. Neither call is the [Elevoc speech-processing route for Bluetooth calls](call-audio.md). All evidence below is static. Lane numbers mean positions in a five-pointer descriptor, not physical microphone or speaker identities.

See also: [Optional gain in the sensor echo canceller](sensor-aec-optional-gain.md).

See also: [Sensor event and echo filter workspaces](sensor-event-aec-workspaces.md).

See also: [Sensor echo cancellation: spectral prediction](sensor-aec-spectral-synthesis.md).

## Callers and state allocation

| Role | Entry | File offset | Call site |
| --- | ---: | ---: | ---: |
| `anc_fir_lms_aec_init` | `0x0054a8c0` | `0x1d3760` | `0x0054a03a` |
| `anc_fir_lms_aec_destroy` | `0x0054a97c` | `0x1d381c` | `0x0054a13a` |
| Shared core constructor | `0x0054ba68` | `0x1d4908` | `0x0054a906 / 0x004c170e / 0x004c1720` |
| Shared processing core | `0x0054d120` | `0x1d5fc0` | `0x0054aa32 / 0x004c1998` |
| `anc_optimal_tf_process` | `0x004c188c` | `0x1e9098` | `0x004c47aa / 0x004c4802` |

The first setup passes 32,000 and 240. The other setup creates two core objects in the transfer-function context T at `T+0x2c/+0x30`. Both setups pass one filter partition and a zeroed option record. The 164-byte core A stores the options at `A+4/+5`, frame length and partition count at `A+0x10/+0x14`, and size fields at `A+0x18/+0x1c/+0x20`. Its constructor at `0x0054ba92..0x0054baa6` chooses **512 transform words**, **256 as the half-length** and **272 retained samples** per input. The two retained buffers `A+0x24/+0x28` start at zero. This is not the event detector's 256-point window or its 136 retained samples.

## What the shared core does

In the two observed calls, let `d` be the desired input (the signal to clean, r1), `x` the reference input (the signal used to predict its correlated component, r2), and `e` the residual output (r3).

1. **Separate histories.** The core appends each new 240-sample block to its own 272-sample history and retains the unwindowed suffix starting at index 240. For contiguous processed blocks the overlap is **272/512 = 53.125%**. It transforms the two joined blocks with `0x0054f410` at `0x0054d362/0x0054d5be`, writing to buffers pointed to by `A+0x30/+0x34`. No window multiply appears in these join/copy paths. The packed transform has a real DC term at index 0, real/imaginary pairs for 1–255, and a real Nyquist term at index 511.
2. **Normalize.** The reference power array at `A+0x44` starts with 10 in all 257 bins. From `0x0054d5e2` it updates as `P ← 0.875P + 0.125|X|²`, including both real endpoints. With the observed zero options, `0x0054d9a8..0x0054da08` writes `q = 0.25/(P + 0.001)` to `A+0x48` (0.001 is the rounded binary32 word `0x3a83126f`). This multiplies the *previous* residual spectrum in `A+0x38`, not the current desired spectrum. The optional helper at `0x0054d5de` is gated by option byte `A+4` and state `A+0x50`. The branch at `0x0054e01e` skips the optional post-update logic when `A+5` is zero.
3. **Update and estimate.** At `0x0054dbf0` the helper `0x0054c620` updates the spectral weights at `A+0x40`. Its interior-bin multiply at `0x0054c704..0x0054c74c` computes the normalized prior residual times the complex conjugate of the reference spectrum in `A+0x3c`, with a per-partition scale from `A+0x88`; the result is added at `0x0054ca2c..0x0054cae4`. For one partition, `A+0x3c` receives the current X at `0x0054dcca`. The synthesis helper at `0x0054cb90` then multiplies the current reference spectrum by the updated weights. The inverse transform at `0x0054dcee` gives the time-domain prediction.
4. **Subtract and return.** The prefix of 272 samples is cleared. Starting at `0x0054dd78`, the retained output interval receives the 240 new desired samples minus the aligned prediction. The transform at `0x0054df20` saves this error block into `A+0x38` for the next update. At `0x0054df60..0x0054dfa2`, `VRINTA.F32` rounds the returned residual to integral floats, with ties away from zero. The following `VRINTZ.F32` leaves those finite integral values unchanged. There is no conversion to signed 24-bit PCM here.

## Two different uses of the same core

**Capture cleanup.** With mode class 2, the call at `0x0054a300` takes lane 1 as desired and lane 3 as reference. The wrapper at `0x0054a9d8` first copies both after scaling by 1/256; at `0x0054aa44..0x0054aa94` it scales the rounded residual by 256 and writes it over lane 1. Lane 3 is not replaced. This takes place before the [producer's event/FIR split](sensor-callbacks.md). Event analysis therefore sees the modified lane 1 when this branch runs, and the FIR wrapper also uses that lane as its second input. The transform processing does not prove which acoustic source lane 3 represents.

**Transfer-function training.** Instead of overwriting capture lanes, `anc_optimal_tf_process` copies three FIR inputs into local buffers at `T+0x14/+0x18/+0x1c`. They are lane 0, lane 1 and the difference lane 4 minus lane 3. It feeds the same core through two conditional selectors:

| Internal selector | Call path | Desired | Reference | Learned weights |
| ---: | --- | --- | --- | --- |
| 1 | FIR stage 2, `0x004c47aa → 0x004c191c` | lane 1 × 1/32 | lane 0 × 1/32 | object at `T+0x2c` |
| 3 | FIR stage 4, `0x004c4802 → 0x004c1944` | (lane 1 − prediction from lane 0) × 1/32 | (lane 4 − lane 3) × 1/32 | object at `T+0x30` |

Both calls reach `0x004c1998` with the output pointer from `T+0x5c`, not a capture buffer. Before selector 3 settles into processing, `0x004c19ac..0x004c1a58` extracts and reverses the first model's time-domain taps into the local convolution's coefficient buffer. At `0x004c1960` the local FIR filters lane 0, then `0x004c196c` subtracts its prediction from the copied lane 1. This is an internal training residual, separate from the capture wrapper's residual.

When stage 3 follows stage 2 and its latch check allows it, `0x004c47ca` calls the tap extractor via `0x004c1a98 → 0x0054e9e4`. It inverse-transforms the first model's weights and copies the first 240 time-domain words into the temporary buffer pointed to by `F+0x184`, where F is the outer FIR context. `0x004c5f24` copies them in order to the buffer at `F+0x84` and in reverse order to the buffer at `F+0x88`. These 240 learned words are not the separate 160-word hardware coefficient update.

Finally, the Tonly feature getter calls `0x0054eb00` on both model objects. That helper returns the pointer at `A+0x40`, so the [low-frequency Tonly ratio](sensor-callbacks.md) compares **learned spectral weights**, not the raw spectra in `A+0x30/+0x34`.

## Reproduce

```sh
python3 analysis/verify_sensor_aec.py unpacked.bin
```

The [checker](../analysis/verify_sensor_aec.py) verifies the image digest, named entries, setup and call sites, selected instructions in the core, normalization constants, training routes and coefficient extraction. It does not run the image or establish audible cancellation, physical channel assignments or consumer mode availability.
