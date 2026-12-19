# realme Buds Air 8 Pro firmware

[English](#english) | [Русский](#русский)

## English

OTA image for firmware `1.1.0.90`, reported by the repository author as captured from Realme Link (`com.realme.link`) on Android during an update. The analysis below is specific to this image.

## Documentation

- [Firmware map](docs/firmware-map.md): every on-disk region, sensor load directory, and measured static-analysis coverage.
- [Firmware analysis](docs/firmware-analysis.md): boot, RTOS, audio, Bluetooth and peripherals.
- [Byte evidence index](docs/byte-evidence.md): query any OTA or unpacked offset and see the evidence status. [Per-region snapshot](docs/coverage-report.md) ranks the largest gaps.
- [Read-only map generator](analysis/map_firmware.py): reproduces the region inventory and optional Thumb census.
- [A2DP frame metadata](docs/codec-operations.md) and [LHDC v5 lossless](docs/lhdc-lossless.md): what the stock decoder path actually selects.

The map covers every byte by address. It does not mean every function has been decompiled. Expand a topic for detailed notes and the checks behind them.

<details>
<summary>Playback, A2DP and codec overlays</summary>

**Playback, buffering and timing**

- [CP audio dispatch](docs/cp-audio.md).
- [Multipoint audio focus](docs/multipoint.md).
- [A2DP buffering](docs/a2dp-latency-factor.md).
- [A2DP: two 10-second timers with different roles](docs/xip-a2dp-two-timer-state.md).
- [Audio startup: trigger countdown and exact masks](docs/xip-audio-trigger-timer.md).
- [Playback clock correction](docs/playback-clock.md).
- [A2DP stream lifecycle](docs/stream-lifecycle.md).
- [PCM: nominal half-buffer period and counter comparison](docs/xip-stream-half-buffer-timing.md).
- [Playback synchronization guards and PID arithmetic](docs/xip-playback-sync-records.md).
- [Audio analysis: why 1,000 skips the timer start](docs/xip-audio-analysis-timer.md).
- [Playback synchronization: history and PID inputs](docs/xip-playback-difference-history.md).
- [Playback and calls: local interval counters](docs/xip-local-audio-interval-counters.md).
- [Playback clock differences: two calculations and their uses](docs/xip-playback-clock-differences.md).
- [Fractional clock steps for playback and capture](docs/xip-codec-fractional-step.md).

**Shared audio path, SBC and AAC**

- [Decoder PCM handoff](docs/codec-pcm.md).
- [Resident CP audio dispatch](docs/cp-resident-audio.md).
- [Codec data tables](docs/codec-data-map.md).
- [Resident CP audio literals and initialization](docs/cp-resident-data.md).
- [SBC and AAC overlay data](docs/sbc-aac-data.md).
- [SBC and AAC nominal audio helpers](docs/sbc-aac-kernels.md).
- [SBC PCM work record and output prefix](docs/sbc-pcm-work-record.md).
- [AAC local PCM staging](docs/aac-pcm-local-staging.md).
- [AAC PCM: two views of the output byte count](docs/aac-pcm-info-bridge.md).

**LHDC and LLAC: slot 6**

- [LLAC synthesis window data](docs/cp6-coefficients.md).
- [LLAC DSP code boundaries](docs/cp6-dsp-code.md).
- [LLAC eight-pair transform and rounding](docs/cp6-radix8-butterfly.md).
- [LLAC 15-pair stage: outputs 0, 5 and 10](docs/cp6-radix15-third-harmonics.md).
- [LLAC 15-pair stage: outputs 3, 6, 9 and 12](docs/cp6-radix15-fifth-harmonics.md).
- [LLAC 15-pair stage: last eight outputs and full check](docs/cp6-radix15-mixed-outputs.md).
- [LLAC: full 120-pair transform and output order](docs/cp6-r120-joined-transform.md).
- [LLAC rotations around the 120-pair transform](docs/cp6-r120-rotation-wrapper.md).
- [LLAC ten-pair arithmetic for the 110-pair transform](docs/cp6-radix10-butterfly.md).
- [LLAC eleven-pair arithmetic and accumulation order](docs/cp6-radix11-butterfly.md).
- [LLAC 110-point transform and output order](docs/cp6-r110-joined-transform.md).
- [LLAC rotations and orthonormal type-IV cosine transform](docs/cp6-generated-rotation-replay.md).
- [LLAC overlap order with synthetic weights](docs/cp6-window-history-composition.md).
- [LLAC: two output planes and final sample packing](docs/cp6-llac-pcm-output-replay.md).
- [LLAC numeric table consumers](docs/cp6-numeric-tables.md).
- [LLAC synthesis state and scalars](docs/cp6-synthesis-state.md).
- [LLAC post-transform arithmetic](docs/cp6-post-transform-math.md).
- [LLAC: spectral neighborhoods and delayed writes](docs/cp6-spectral-neighborhood-fill.md).
- [LLAC: spectral fill and subsequent gain](docs/cp6-spectral-fill-gain-join.md).
- [LLAC: the RAM2 power wrapper](docs/ram2-cp6-power-wrapper.md).
- [LLAC spectral scaling routines](docs/cp6-spectral-scale-reconstruction.md).
- [RAM2: base-ten power arithmetic in CP6 and CP0](docs/ram2-base10-power-core.md).
- [LLAC local sample staging](docs/cp6-local-sample-staging.md).
- [CP6 envelope exponent interpolation](docs/cp6-envelope-exponent-interpolation.md).
- [LLAC envelope: signed sine coefficients and fused sums](docs/cp6-envelope-trig-basis.md).
- [LLAC: 16 envelope knots and the inverse cosine transform](docs/cp6-envelope-knot-cosine-composition.md).
- [LLAC: from envelope knots to linear gain](docs/cp6-envelope-knot-to-linear-gain.md).

**LHDC v5: slot 8**

- [LHDC v5 nominal DSP data](docs/cp8-data-map.md).
- [LHDC v5 nominal DSP kernels](docs/cp8-dsp-code.md).
- [LHDC v5 twiddle generation and rounding](docs/cp8-generated-twiddles.md).
- [LHDC v5 fixed-point data and operations](docs/cp8-fixed-point-detail.md).
- [LHDC v5: conditioned exponential gain](docs/cp8-conditioned-exponential-gain.md).
- [LHDC v5: adaptive group steps before smoothing](docs/cp8-group-step-recurrence.md).
- [LHDC v5 local output conversion](docs/cp8-local-audio-math.md).
- [LHDC v5 spectral gap filling](docs/cp8-spectral-zero-run-fill.md).
- [LHDC v5: Q20 spectral products and remaining samples](docs/cp8-spectral-q20-products.md).
- [CP8 synthesis window coefficients](docs/cp8-window-coefficient-quantization.md).
- [LHDC v5 synthesis rotations and scratch reuse](docs/cp8-synthesis-rotations.md).
- [LHDC v5 overlap reconstruction](docs/cp8-overlap-reconstruction.md).
- [LHDC v5 alternate local overlap path](docs/cp8-synthesis-overlap-alternative.md).

**LHDC v5 transform stages and numerical checks**

- [LHDC v5 five-way input scaling and rounding](docs/cp8-radix5-input-normalization.md).
- [LHDC v5 symmetric radix-5 outputs](docs/cp8-radix5-symmetric-outputs.md).
- [LHDC v5 three-way combination and signed shifts](docs/cp8-radix3-combination.md).
- [LHDC v5 final radix-4 stages](docs/cp8-radix4-final-combination.md).
- [LHDC v5 comparison with a direct 240-point transform](docs/cp8-r240-numeric-check.md).
- [LHDC v5 transform with reconstructed coefficients](docs/cp8-r240-twiddle-replay.md).
- [LHDC v5 three-way merges at lengths 120 and 480](docs/cp8-three-way-merges.md).
- [LHDC v5 two-way merge at lengths 120 and 480](docs/cp8-radix2-combination.md).
- [LHDC v5 four-way merges at lengths 120 and 480](docs/cp8-outer-radix4-merges.md).
- [LHDC v5: complete checks for all three transform sizes](docs/cp8-joined-transforms.md).
- [LHDC v5 transform setup: stored factors and lengths](docs/cp8-transform-factor-cursors.md).
- [LHDC v5 synthesis and the type-IV cosine transform](docs/cp8-real-synthesis-dct.md).
- [LHDC v5 two-block inverse transform and overlap](docs/cp8-imdct-overlap.md).
- [LHDC v5: quantized output and raw overlap history](docs/cp8-quantized-overlap-replay.md).
- [LHDC v5: output representation and lane order](docs/cp8-pcm-output-layout.md).
- [LHDC v5: following quantized words into PCM lanes](docs/cp8-quantized-pcm-lane-join.md).
- [LHDC v5: separate lane histories for overlap](docs/cp8-overlap-lane-history.md).
- [LHDC v5: preparation of the PCM staging buffer](docs/cp8-pcm-staging-prefill.md).

</details>

<details>
<summary>EQ, gain and spatial audio</summary>

**Hearing tests and compensation**

- [Hearing and ear scan](docs/hearing-and-ear-scan.md).
- [Hearing compensation: gain limits and class selection](docs/xip-hearing-compensation-gain-policy.md).
- [Hearing test tone synthesis and fades](docs/xip-hearing-tone-renderer.md).
- [Ear scan spectrum and averaging](docs/xip-ear-scan-spectrum.md).
- [Ear scan: smoothing and mixed signs](docs/xip-ear-scan-spectrum-smoothing.md).
- [Ear scan: frequency, gain and Q limits](docs/xip-ear-scan-local-eq-row-limits.md).
- [Ear scan: sorting and tied rows](docs/xip-ear-scan-local-row-ordering.md).
- [Ear scan: which runs become candidates](docs/xip-ear-scan-local-run-candidates.md).
- [Upper RAM: real FFT and mirror arithmetic](docs/upper-ram-real-fft-forward-fold.md).
- [Hearing compensation in playback EQ](docs/hearing-compensation-playback-eq.md).
- [Hearing compensation shelf coefficients](docs/hearing-compensation-shelf-coefficients.md).

**Equalization and spatial audio**

- [EQ coefficient installation](docs/eq-installation.md).
- [Six-band EQ overlay and gain caps](docs/xip-playback-six-band-overlay.md).
- [Playback EQ reference and header offset](docs/xip-playback-eq-reference-preset.md).
- [Equalizer coefficient preparation](docs/eq-coefficients.md): parameter records, band bounds, and generated coefficient blocks.
- [Equalizer sine and cosine kernels](docs/xip-f32-eq-trig-kernels.md).
- [Angle reduction in the binary32 EQ path](docs/xip-f32-medium-angle-reduction.md).
- [Dynamic EQ type 8: all five coefficients](docs/xip-type8-eq-coefficients.md).
- [EQ types 9 and 10: coefficient rounding](docs/xip-type9-type10-eq-coefficients.md).
- [Dynamic EQ sample order and filter state](docs/upper-ram-deq-output-biquad.md).
- [Dynamic EQ per-band levels and state](docs/upper-ram-deq-band-analysis.md).
- [Dynamic EQ initial gains and envelope coefficients](docs/xip-deq-setup-envelope-coefficients.md).
- [Playback dynamic EQ: buffer sizes and lifetime](docs/xip-playback-deq-workspaces.md).
- [Dynamic EQ: analysis filters and shared history](docs/xip-deq-analysis-band-constructor.md).
- [Dynamic EQ from a synthetic input to the filtered samples](docs/deq-synthetic-numeric-chain.md).
- [Dynamic EQ to signed 16-bit and 24-bit PCM](docs/deq-synthetic-pcm-output.md).
- [Audio data near the end of XIP](docs/xip-audio-tail.md).
- [Dynamic EQ level and gain smoothing](docs/xip-dynamic-eq-gain-update.md).
- [Dynamic EQ blend and release](docs/ram2-playback-dynamic-eq-blend.md).
- [Dynamic EQ lane selection and duplication](docs/ram2-playback-eq-lane-adapter.md).
- [Spatial PCM processing](docs/spatial-audio.md).
- [Spatial PCM: delay lines and feedback](docs/xip-spatial-delay-rings.md).
- [Spatial PCM: filtering before the delay lines](docs/xip-spatial-delay-prefilter.md).
- [Spatial PCM: mixing paired delay lines](docs/xip-spatial-delay-pair-mix.md).
- [Spatial PCM: which buffers reset on transitions](docs/xip-spatial-transition-clears.md).
- [Spatial FIR: allocation and lifetime of the buffers](docs/xip-spatial-fir-workspace-lifetime.md).
- [Spatial PCM: two blocks through the delay stage](docs/xip-spatial-delay-block-replay.md).
- [Spatial PCM: scratch capacity and lane order](docs/xip-spatial-delay-scratch-lifetime.md).
- [Stereo mixing and lane scales](docs/xip-spatial-lane-transition.md).
- [Stereo fade and high-rate sample expansion](docs/xip-spatial-transition-control.md).
- [Quiet PCM consumers](docs/quiet-routing.md).

**Gain and converter settings**

- [Audio gain and DRC](docs/audio-gain.md).
- [PCM gain curves and timing](docs/xip-pcm-gain-curves.md).
- [Decibels, linear gain and mute](docs/xip-playback-db-linear-gain.md).
- [Capture, main and DAC2 gain conversion](docs/xip-codec-gain-quantizers.md).
- [Playback level and envelope coefficients](docs/xip-playback-level-envelope.md).
- [Software gain from the callback to PCM](docs/xip-playback-software-gain-route.md).
- [PCM gain across separate sample lanes](docs/xip-pointer-array-pcm-gain.md).
- [Playback: primary and auxiliary gain slots](docs/xip-playback-gain-handle-lifecycle.md).
- [Logarithm and exponential in PCM gain](docs/ram2-pcm-log-exp.md).
- [DAC routing and playback rate keys](docs/xip-playback-dac-rate-paths.md).
- [DAC offset checks and playback gain](docs/xip-playback-dc-compensation.md).
- [Analog gain steps and digital compensation](docs/xip-analog-input-gain-balance.md).
- [Capture path masks and channel order](docs/xip-input-path-config.md).

**PCM buffers and resampling**

- [Local playback timing callbacks](docs/xip-playback-clock-logic.md).
- [RAM2 local resampling arithmetic](docs/ram2-resample-recurrence.md).
- [RAM2: four-lane decimation and rounding order](docs/ram2-four-lane-decimator-replay.md).
- [Local PCM ring reader](docs/xip-local-pcm-worker.md).
- [Local voice capture: admission and PCM cursor handling](docs/xip-voice-pcm-capture-admission.md).
- [Local PCM ring: write, wrap and reset](docs/upper-ram-voice-pcm-ring-append.md).
- [RAM2 sample repetition before filtering](docs/ram2-rate-expansion.md).
- [Audio ring position from a RAM2 snapshot](docs/ram2-audio-ring-position.md).
- [Local XIP audio arithmetic](docs/xip-local-audio-math.md).

**Audio state and RAM helpers**

- [Upper RAM audio helpers](docs/upper-ram-audio.md).
- [Spatial FIR: reversed taps and history across blocks](docs/upper-ram-spatial-fir-block.md).
- [Spatial PCM: high-rate filtering and decimation](docs/xip-spatial-high-rate-decimation.md).
- [RAM1 voice and timing routines](docs/ram1-audio.md).
- [Boot clock request: voting and expiry](docs/xip-boot-clock-request.md).
- [Initialized audio registry data](docs/init-audio-state.md).
- [RAM2 terminal audio structures](docs/ram2-final-audio.md).
- [Local XIP audio state and callbacks](docs/xip-audio-state-islands.md).
- [Call playback EQ: 14 active and 26 unused slots](docs/xip-call-playback-eq-template.md).
- [Initial sound and UI state](docs/init-sound-state.md).

</details>

<details>
<summary>Call audio, voice processing and CP0</summary>

**Call path and PCM handoff**

- [Call audio](docs/call-audio.md).
- [Local ring-tone timers and cancellation](docs/xip-local-ringtone-timers.md).
- [mSBC and CVSD workspaces: setup and cleanup](docs/xip-call-codec-workspaces.md).
- [Call PCM: paired 8 kHz sample-rate converters](docs/xip-call-plc-resampler-pair.md).
- [Voice module lists and preset order](docs/voice-module-registry.md).
- [Main voice PCM adapter](docs/main-voice-pcm-adapter.md).
- [Call PCM channel order at the RAM1 handoff](docs/ram1-voice-pcm-handoff.md).
- [Voice graph boundary keys](docs/xip-voice-graph-interface.md).
- [Main MCU call PCM output](docs/main-call-pcm-output.md).
- [Local call PCM gain processing](docs/main-call-gain-processing.md).
- [Call playback readiness and PCM staging](docs/main-call-playback-readiness.md).

**Routing and callback order**

- [Call DSP buffers and connections](docs/xip-voice-route-buffers.md).
- [CP0 beamformer and noise-suppression routes](docs/cp0-voice-route-rows.md).
- [CP0 beamformer phase vector](docs/cp0-beamformer-phase-vector.md).
- [CP0 beamformer complex weights and output](docs/cp0-beamformer-complex-output.md).
- [CP0 beamformer output replacement and suffixes](docs/cp0-beamformer-output-routing.md).
- [CP0 alternate spectrum: power tracking and selection](docs/cp0-beamformer-alternate-selection.md).
- [CP0 beamformer: 32 nonzero control weights](docs/cp0-beamformer-control-taper.md).
- [Voice callback order and final PCM conversion](docs/xip-voice-process-order.md).
- [CP0 voice frame handoff and worker order](docs/cp0-voice-frame-dispatch.md).
- [CP0 voice: input tags, frame length and transform size](docs/cp0-voice-init-geometry.md).
- [CP0 voice modules: objects and callback binding](docs/cp0-voice-module-construction.md).
- [CP0 postfilter: 16 workspace requests](docs/cp0-postfilter-workspace-layout.md).
- [Voice workspace requests and layout](docs/voice-workspace-sizing.md).
- [RAM1 voice DSP helpers](docs/ram1-voice-dsp.md).
- [Beamformer: five stock parameters and their consumers](docs/cp0-beamformer-stock-parameters.md).

**Voice signal processing**

- [Voice input gain and high-pass processing](docs/xip-input-plugin-process.md).
- [Voice scene history and decisions](docs/xip-voice-scene-analysis.md).
- [Voice: two uses of the same block exponent](docs/cp0-voice-block-exponent-join.md).
- [Voice sample format conversion](docs/xip-voice-format-conversion.md).
- [Voice STFT input lanes](docs/xip-voice-stft-analysis-module.md).
- [CP0 reference spectra and residual selection](docs/cp0-cross-spectrum-cancellation.md).
- [CP0 echo cancellation: reusing the previous estimates](docs/cp0-lec-two-frame-cancellation.md).
- [Voice echo cancellation: reference level and update decision](docs/xip-lec-reference-update-gate.md).
- [Voice inverse transform and overlap](docs/xip-stft-synthesis-lanes.md).
- [Crossfades between voice EQ profiles](docs/xip-multi-eq-transitions.md).
- [Call compressor gain and smoothing](docs/xip-call-drc-gain.md).
- [Sensor echo cancellation](docs/sensor-aec.md).
- [Sensor echo cancellation: spectral prediction](docs/sensor-aec-spectral-synthesis.md).
- [Sensor echo cancellation: when the weights change](docs/sensor-aec-weight-update-order.md).
- [Voice capture and encoding](docs/voice-audio.md).

**CP0 code and data**

- [CP slot 0 module code](docs/cp0-code.md).
- [CP0 layer scheduling and history moves](docs/cp0-layer-run-state.md).
- [CP model data boundaries](docs/cp-model-map.md).
- [CP slot 0 library boundaries](docs/cp0-tail.md).
- [Resident codec-overlay audio utilities](docs/cp0-audio-utilities.md).
- [Upper-RAM voice processing helpers](docs/upper-ram-voice-init.md).
- [Voice DSP buffer reset](docs/xip-voice-buffer-reset.md).

**Local DSP arithmetic**

- [CP0 FFT construction, packing and scaling](docs/cp0-audio-transform.md).
- [CP0 real FFT: mirrored bins and endpoints](docs/cp0-real-fft-mirror-fold.md).
- [CP0 FFT: reordering complex pairs](docs/cp0-fft-pair-permutation.md).
- [CP0 FFT: first complex radix-4 stage](docs/cp0-fft-first-radix4-stage.md).
- [CP0 FFT: strided stages and fused rotations](docs/cp0-fft-strided-radix4-stage.md).
- [CP0 FFT: complete forward and inverse host replay](docs/cp0-real-fft-forward-inverse.md).
- [CP0 FFT: coefficients from the firmware arithmetic](docs/cp0-fft-stock-coefficient-generation.md).
- [CP0 voice: two-hop spectral loopback](docs/cp0-voice-stft-two-hop-replay.md).
- [CP0 voice DSP math](docs/cp0-voice-nominal-math.md).
- [CP0 four-band RMS and held ratios](docs/cp0-ratio-smoothing.md).
- [CP0 voice setup: conversion of gain and power factors](docs/cp0-voice-setup-scalar-maps.md).
- [CP0 postfilter: reference magnitudes and band inputs](docs/cp0-postfilter-reference-band-input.md).
- [CP0 postfilter: stock gain inputs and band centers](docs/cp0-postfilter-stock-gain-maps.md).
- [CP0 postfilter: reusing the reference buffer for power](docs/cp0-postfilter-fused-power-workspace.md).
- [CP0 gain interpolation across bins](docs/cp0-band-gain-interpolation.md).
- [CP0 local PCM reconstruction](docs/cp0-local-audio-math.md).
- [CP0 voice filter literals](docs/cp0-voice-filter-literals.md).
- [CP0 voice spectral kernels](docs/cp0-voice-bin-kernels.md).
- [CP0 voice fusion: two history ratios and one phase control](docs/cp0-voice-fusion-history-control.md).
- [CP0 postfilter: smoothing 40 spectral groups](docs/cp0-postfilter-run-smoothing.md).
- [CP0 postfilter: gain curves for two spectral groups](docs/cp0-postfilter-run-gain-curves.md).
- [CP0 complex audio post-filter](docs/cp0-complex-audio-gain.md).
- [CP0 scalar output and optional complex phase](docs/cp0-complex-phase-restoration.md).
- [CP0 logarithmic magnitudes and source order](docs/cp0-voice-log-magnitude.md).

**CP0 voice statistics and level estimates**

- [CP0 local voice statistics](docs/cp0-voice-statistic-update.md).
- [CP0 startup averaging and rounding](docs/cp0-anf-startup-average.md).
- [CP0 adaptation of two level estimates](docs/cp0-anf-dual-level-adaptation.md).
- [CP0 threshold between two level comparisons](docs/cp0-anf-level-comparison.md).
- [CP0 consecutive decisions and level resets](docs/cp0-anf-decision-streaks.md).
- [CP0 local voice analysis arithmetic](docs/cp0-voice-analysis-arithmetic.md).
- [CP0 spectral means and residual restore](docs/cp0-local-spectral-reduction.md).
- [CP0 spectral statistics and reset gate](docs/cp0-spectral-normalization.md).

**Quantization, activation and workspace**

- [CP0 signed-16 sigmoid and tanh arithmetic](docs/cp0-quantized-activation.md).
- [Voice workspace and overlapping STFT copies](docs/ram1-voice-work-and-overlap-copy.md).
- [CP0 PReLU groups and signed quantization](docs/cp0-prelu-quantization.md).
- [CP0 QCVT scaling and conversion](docs/cp0-qcvt-conversion.md).
- [CP0 activation calls and return values](docs/cp0-activation-dispatch.md).

</details>

<details>
<summary>Voice DSP: 18 compiled operators</summary>

The [operator index](docs/init-audio-state.md#operator-index) maps 18 names to their IDs and constructors. The separately traced CP registration list has just four entries: CONV1, RESHAPE, GRU and VMUL. Compiled code alone does not establish which operators run on the earbuds.

- [CONV1 and the shared DCNN1_X constructor](docs/cp0-conv1-operator.md).
- [GRU gate and state sequence](docs/cp0-gru-operator.md).
- [RESHAPE and VMUL in slot 0](docs/cp0-reshape-vmul.md).
- [Mean-square operator and its constructor](docs/xip-mean-square-operator.md).
- [MEAN across input buffers](docs/xip-mean-operator.md).
- [ADD scaling and signed output](docs/xip-add-operator.md).
- [CHUNK output layout](docs/xip-chunk-operator.md).
- [CONCAT memory layouts](docs/xip-concat-operator.md).
- [FEATNORM and per-row RMS](docs/xip-feature-normalization.md).
- [DEPTH_CONV1 setup and numeric handoff](docs/xip-depth-conv1-operator.md).
- [LAYER_NORM2 and row statistics](docs/xip-layer-normalization.md).
- [FC input and output layout](docs/xip-fc-operator.md).
- [LSTM setup and local state](docs/xip-lstm-operator.md).
- [B_GRU setup and local state](docs/xip-bgru-operator.md).
- [DSTCN_DSCNN setup and frame flow](docs/xip-dstcn-dscnn-operator.md).
- [TCN setup and frame flow](docs/xip-tcn-operator.md).

</details>

<details>
<summary>ANC, wind, leakage and noise classification</summary>

**Registration, rates and configuration**

- [Eight ANC-assist modules: setup masks and frame rates](docs/assist-registration.md).
- [ANC assist: rate checks and input groups](docs/xip-assist-rate-dispatch.md).
- [ANC core startup and spectrum](docs/xip-anc-assist-core.md).
- [ANC configuration: decoded fields and remaining gaps](docs/assist-config-coverage.md).
- [Shared ANC setup fields and derived gates](docs/xip-anc-assist-config-prefix.md).
- [Partial updates before the full configuration copy](docs/xip-anc-assist-update-copy.md).
- [XIP local ANC and audio worker labels](docs/xip-anc-worker-labels.md).

**Local wind, leakage and noise callbacks**

- [MCU noise and wind callbacks](docs/main-anc-event-consumers.md).
- [Wind and KWS callbacks: masks and PCM](docs/xip-wd-kws-local-callbacks.md).
- [PNC and custom leak calculations](docs/xip-pnc-custom-leak-assist.md).
- [The FIR leak callback and its configuration flag](docs/xip-fir-anc-leak-assist.md).
- [Noise configuration and result fields](docs/xip-noise-assist-setup.md).
- [Noise thresholds, polling and weighted score](docs/xip-noise-assist-score.md).
- [Wind and leakage parameter selection](docs/xip-anc-assist-leak-wd-config.md).

**Pilot and gain state**

- [Pilot callback, sample count and rate](docs/xip-pilot-reference-callback.md).
- [Pilot delay and trend thresholds](docs/xip-anc-assist-pilot-config.md).
- [Wind module: target and per-step update](docs/xip-wd-guarded-state-step.md).
- [Pilot phase and quarter-wave lookup](docs/xip-pilot-quarter-wave.md).
- [Pilot interpolation and filter history](docs/xip-anc-assist-interpolation.md).

**FIR processing and coefficient banks**

- [Five input planes and two high-pass sections](docs/xip-fir-assist-front-end.md).
- [ANC-assist FIR banks and rate selectors](docs/xip-dsp-coefficient-banks.md).
- [ANC-assist FIR processing and history](docs/xip-assist-fir-processing.md).
- [FIR interpolation phases and history](docs/xip-assist-fir-interpolation.md).

**Local gain and filter coefficients**

- [ANC gain table and local lookup](docs/xip-anc-local-gain-lookup.md).
- [ANC biquad banks and identity sections](docs/xip-anc-iir-bank-preparation.md).
- [ANC mode records and presence masks](docs/xip-anc-mode-records.md).
- [ANC gain banks and a 512-step ramp](docs/xip-anc-gain-banks.md).
- [ANC fade-out and whole-slot changes](docs/xip-anc-fade-and-slot-reset.md).
- [ANC mailbox: five internal dispatch cases](docs/xip-anc-mailbox-dispatch.md).
- [ANC: which row changes use both ramps?](docs/xip-anc-mode-transition-matrix.md).
- [ANC capture: local setup and result handler](docs/xip-anc-local-capture-setup.md).
- [MCPP audio setup: five application mutex slots](docs/xip-mcpp-audio-synchronization.md).

**Sensor data flow and modes**

- [Sensor-hub DSP entry points](docs/sensor-dsp.md): recovered FIR-LMS, event and wind processing routines.
- [Sensor DSP frames and results](docs/sensor-frame-processing.md).
- [Sensor results reaching the MCU](docs/sensor-results.md).
- [Sensor DSP dispatch tables](docs/sensor4-modes.md).
- [Sensor hub ANC constants](docs/sensor4-anc-constants.md).
- [Noise, wind and howling status tables](docs/sensor-event-state-labels.md).

**Sensor decisions**

- [Sensor event and wind pipeline](docs/sensor-wind-event.md).
- [Wind status during a pending transition](docs/sensor-wind-pending-transitions.md).
- [Sensor wind metric smoothing](docs/sensor-wind-metric-smoothing.md).
- [Tone peaks and the four howling tests](docs/sensor-tone-peak-classification.md).
- [Noise thresholds and transition counters](docs/sensor-noise-transitions.md).
- [Leakage detection by power ratio](docs/sensor-leak-power-ratio.md).
- [Near-speech detector and ANC gate](docs/sensor-near-speech-metric.md).

</details>

<details>
<summary>Sensor DSP, FIR and spectrum analysis</summary>

**Callbacks and data layout**

- [Adaptive FIR updates](docs/sensor-fir.md).
- [Sensor FIR: which taps the quantizer reads](docs/sensor-fir-tap-layout-and-raw-quantization.md).
- [Sensor FIR: power-ratio calculation](docs/sensor-fir-power-ratio-report.md).
- [Sensor DSP callbacks](docs/sensor-callbacks.md).
- [Tonly score: exact boundaries between four references](docs/sensor-tonly-nearest-reference.md).
- [Tonly score: complex division and logarithmic averaging](docs/sensor-tonly-ratio-aggregation.md).
- [Sensor transform tables](docs/sensor-tables.md).
- [Sensor library dispatch](docs/sensor0-code.md).
- [Sensor segment 2 data](docs/sensor2-data.md).
- [Sensor runtime callbacks](docs/sensor0-runtime.md).
- [Sensor PCM: three stream wrappers and sample counts](docs/sensor-stream-pcm-contract.md).
- [Sensor segment 5 data](docs/sensor5-data.md).
- [Small sensor-hub records](docs/sensor-small-records.md).
- [Sensor hub DSP tables and consumers](docs/sensor2-dsp-tables.md).

**Resampling, filter limits and local arithmetic**

- [Sensor hub numeric helpers](docs/sensor0-numeric-math.md).
- [Base-10 approximations for gain and noise levels](docs/sensor-base10-approximations.md).
- [Sensor PCM decimator arithmetic](docs/sensor-decimator-math.md).
- [Sensor sample expansion and filter order](docs/sensor-rate-expansion.md).
- [Sensor resampler frequency response](docs/sensor-resampler-response.md).
- [Sensor biquad fallback at half the sample rate](docs/sensor-biquad-nyquist-fallback.md).
- [Sensor filter parameter bounds](docs/sensor-filter-parameter-bounds.md).

**Adaptive filters and state updates**

- [Sensor FIR quantization and state](docs/sensor-fir-quantization.md).
- [Sensor FIR: full convolution and retained prefix](docs/sensor-fir-coefficient-convolution.md).
- [Sensor FIR signal staging](docs/sensor-fir-signal-path.md).
- [Sensor FIR: training accumulators and sample history](docs/sensor-training-fir-accumulation.md).
- [Sensor spectral state update](docs/sensor-spectral-state-update.md).
- [Sensor spectral convergence metric](docs/sensor-spectral-metric-readout.md).
- [Sensor DSP timing and report counters](docs/sensor-dsp-reporting.md).
- [Sensor FIR: one timing sample per invocation](docs/sensor-fir-stream-profiler.md).
- [Sensor biquad type selection and gain](docs/sensor-biquad-design.md).
- [Sensor biquads: band-pass, notch and all-pass responses](docs/sensor-biquad-band-notch-allpass.md).
- [Sensor biquads: peak and shelf responses](docs/sensor-biquad-peak-and-shelves.md).
- [Optional gain in the sensor echo canceller](docs/sensor-aec-optional-gain.md).
- [Recovering filter taps from the sensor echo canceller](docs/sensor-aec-tap-extraction.md).
- [Echo cancellation: weights for filter partitions](docs/sensor-aec-partition-weights.md).
- [Sensor echo cancellation: updating partition weights](docs/sensor-aec-adaptive-partition-scales.md).
- [Sensor real FFT input and output layouts](docs/sensor-real-fft-forward-layout.md).
- [Sensor real FFT: paired interior bins](docs/sensor-real-fft-interior-pairs.md).
- [Sensor FFT ordered swaps and digit reversal](docs/sensor-fft-permutation.md).
- [Sensor complex FFT: the first split and the 64-point worker](docs/sensor-complex-fft-radix-entry.md).
- [Sensor radix-8 arithmetic and fused products](docs/sensor-complex-fft-radix8-butterfly.md).
- [Sensor complex FFT: complete transform checks](docs/sensor-complex-fft-composition.md).
- [FIR stage counters and coefficient updates](docs/sensor-fir-stage-config.md).
- [Sensor FIR: calibration gain and repeated target updates](docs/sensor-fir-calibrated-gain-replay.md).
- [Sensor FIR: 320 reversed taps and quantization](docs/sensor-fir-generated-bank-q15.md).
- [FIR controller snapshots and diagnostic cadence](docs/sensor-fir-controller-snapshot.md).

**Workspaces, transforms and windows**

- [Sensor event and echo filter workspaces](docs/sensor-event-aec-workspaces.md).
- [Sensor echo cancellation: input scales and output rounding](docs/sensor-aec-capture-numeric-contract.md).
- [Sensor event FFT plan and generated twiddles](docs/sensor-event-fft-plan.md).
- [Sensor FFT: the even-length boundary in radix 4](docs/sensor-event-radix4-even-span.md).
- [Sensor window power and reference level](docs/sensor-event-window-power.md).
- [Sensor window energy by hop phase](docs/sensor-window-overlap-energy.md).

</details>

<details>
<summary>Touch, wear, battery and case</summary>

**User actions and power states**

- [Gesture settings](docs/gesture-settings.md).
- [Peripheral state machines](docs/peripherals.md).
- [Capacitive wear and gestures](docs/capsensor.md).
- [Case, dock and wear: local event debounce](docs/xip-bud-debounce-timer.md).
- [Capacitive gesture timing and candidate selection](docs/capsensor-gesture-timing.md).
- [Wear detection: reference updates and moving averages](docs/capsensor-wear-working-differences.md).
- [Wear detection: short and long medians](docs/capsensor-wear-median-stability.md).
- [Wear candidates and their separate persistence counters](docs/capsensor-wear-persistence.md).
- [Wear thresholds, retry and callback delivery](docs/capsensor-wear-threshold-handoff.md).
- [Capacitive snapshot: sorted fields and readiness](docs/capsensor-sample-snapshot.md).
- [Wear detection: two history stability tests](docs/capsensor-wear-history-stability.md).
- [Key dispatch](docs/key-dispatch.md).
- [Key debounce: stable states and resets](docs/xip-key-debounce-state.md).
- [Battery reporting](docs/battery-reporting.md).
- [Battery level: three independent qualification counters](docs/xip-battery-local-qualification.md).
- [Call gestures](docs/call-gestures.md).
- [Battery warning sounds](docs/power-prompts.md).
- [Board power states](docs/board-power.md).
- [Case input: sampling and event suppression](docs/xip-case-sample-latch-join.md).
- [Wear and media controls](docs/wear-behavior.md).
- [Wear controls: three separate time intervals](docs/xip-wear-media-timing.md).

**Initial values and records**

- [ANC and audio startup data](docs/init-peripherals.md).
- [Peripheral initializer records](docs/init-peripheral-tail.md).
- [Audio and peripheral initialization records](docs/init-audio-peripheral-state.md).
- [Local UI and audio initializers](docs/init-ui-audio-defaults.md).
- [Capsensor state initializers](docs/capsensor-state-init.md).
- [Local audio control initializers](docs/init-local-audio-controls.md).

**Measurements, calibration and timing**

- [Capsensor baseline and state tracking](docs/capsensor-baseline-math.md).
- [Peripheral sample and state transitions](docs/peripheral-sampling-state.md).
- [NTC histories: raw samples and temperature classification](docs/xip-ntc-sample-window.md).
- [Local battery level state](docs/battery-level-state.md).
- [Battery level: accumulator and integer steps](docs/xip-battery-gauge-accumulator.md).
- [Battery samples: five-slot average and coarse level](docs/xip-battery-sample-window.md).
- [Battery sampling: one timer and two requested periods](docs/xip-battery-sample-cadence.md).
- [Battery plug events: qualification and timer restarts](docs/xip-battery-plug-debounce.md).
- [Local case or wear state transition](docs/case-and-wear-transition.md).
- [Shared application timer queue](docs/xip-app-timer-queue.md).
- [Capsensor calibration arithmetic](docs/capsensor-calibration-arithmetic.md).
- [Capsensor calibration code adjustment](docs/xip-capsensor-adjustment.md).

</details>

<details>
<summary>Voice prompts and local audio controls</summary>


- [Embedded prompt audio](docs/prompt-assets.md): SBC banks and the verified resource catalogue.
- [Voice prompt queue](docs/prompt-queue.md).
- [Playback timing flag and prompt protection timer](docs/xip-playback-timer-records.md).
- [Voice prompt source records](docs/xip-prompt-source-records.md).
- [Local prompt playback configuration](docs/xip-prompt-playback-config.md).
- [Prompt playback rate from a saved 12-byte record](docs/xip-prompt-rate-config.md).
- [Prompt stream: start, fade and stop](docs/xip-prompt-stream-lifecycle.md).
- [PCM fade completion: three qualifying passes](docs/xip-aux-pcm-fade-completion.md).
- [Local prompt sample worker](docs/xip-prompt-sample-worker.md).
- [Local prompt gain targets](docs/xip-prompt-playback-fade.md).
- [Local audio and control labels](docs/xip-audio-ui-labels.md).

</details>

<details>
<summary>Memory regions and code layout</summary>

- [RTOS thread creation](docs/rtos-threads.md).
- [RTX timer callbacks: deadlines, queue slots and execution](docs/rtx-timer-callback-queue.md).
- [RTX: 21 thread records and their stack reservations](docs/rtx-thread-descriptor-index.md).
- [AudioFlinger objects and operation names](docs/xip-audioflinger-records.md).
- [Runtime event dispatch](docs/runtime-dispatch.md).
- [MCU initialized data](docs/init-data-map.md).
- [Main RAM2 code and tables](docs/ram2-map.md).
- [RAM2 angle reduction for sine and cosine](docs/ram2-f64-medium-angle-reduction.md).
- [RAM2 sine and cosine polynomial kernels](docs/ram2-f64-trig-kernels.md).
- [Main XIP data tables](docs/xip-tables.md).
- [Codec clock and gain tables](docs/xip-layout.md).
- [Main XIP dispatch evidence](docs/xip-mixed.md).
- [Opus tables after the sensor image](docs/xip-post-sensor.md).
- [Peripheral dispatch in XIP](docs/xip-peripheral-dispatch.md).
- [Peripheral data in XIP](docs/xip-peripheral-data.md).
- [RAM2 library helpers](docs/ram2-utilities.md).
- [RAM1 nominal utility entries](docs/ram1-utilities.md).
- [XIP peripheral literals](docs/xip-peripheral-literals.md).
- [RAM2 tail utility routines](docs/ram2-tail.md).
- [RAM2 and sensor: seven matching half-windows](docs/ram2-mirrored-half-window-bank.md).
- [Main and sensor: four matching IIR presets](docs/ram2-mirrored-iir-resampler-presets.md).

</details>

<details>
<summary>Diagnostic strings and cross-references</summary>


- [Additional XIP audio records](docs/xip-label-neighbors.md).
- [XIP audio labels and callers](docs/xip-label-dispatch.md).
- [XIP calibration and audio records](docs/xip-label-middle.md).
- [Earlier Main XIP audio labels](docs/xip-label-earlier.md).
- [XIP timer and audio labels](docs/xip-timer-audio-labels.md).
- [XIP codec HAL audio labels](docs/xip-codec-hal-labels.md).
- [XIP media worker labels](docs/xip-media-worker-labels.md).
- [XIP codec worker labels](docs/xip-codec-worker-labels.md).
- [XIP voice DSP and audio labels](docs/xip-voice-dsp-labels.md).
- [Media startup labels](docs/xip-media-init-labels.md).

</details>

## File metadata

- Filename: `realme Buds Air8 Pro&643&1.1.0.90.bin`
- Version: `1.1.0.90`
- Compressed size: `1454206` bytes
- Unpacked size: `2377308` bytes (19 LZMA chunks)
- MD5: `0391f6cc6d41cc6d1f21a5c75cca9e7a`
- Unpacked SHA-256: `c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd`
- OTA SHA-256: `9baddb14dbb6ac945d0191bf41d907a1610528c2357f7919884ed68898a6b61f`
- Trailer at offset `0x163050`:
  - `CRC32_OF_IMAGE=0x4E9CC64B`
  - `PRODUCT_ID=0x066C12`

## Container format

The image is not encrypted. It starts with `0xFFFFFFFF`, followed by 19 raw `FORMAT_ALONE` LZMA chunks prefixed with a 4-byte big-endian compressed length (`128 KiB` per full chunk), and ends with the ASCII trailer at `0x163050`.

```python
import hashlib, lzma, struct, zlib
from pathlib import Path

data = Path("realme Buds Air8 Pro&643&1.1.0.90.bin").read_bytes()
assert data[:4] == b"\xff" * 4
end = data.rindex(b"CRC32_OF_IMAGE=")
assert end == 0x163050
assert zlib.crc32(data[:end + len(b"CRC32_OF_IMAGE=0x")]) == 0x4E9CC64B

pos, chunks = 4, []
while pos < end:
    assert pos + 4 <= end
    size = struct.unpack_from(">I", data, pos)[0]
    pos += 4
    assert 13 <= size <= end - pos
    dec = lzma.LZMADecompressor(lzma.FORMAT_ALONE)
    chunk = dec.decompress(data[pos:pos + size], max_length=131073)
    assert dec.eof and not dec.unused_data and len(chunk) <= 131072
    chunks.append(chunk)
    pos += size

assert [len(chunk) for chunk in chunks] == [131072] * 18 + [18012]
unpacked = b"".join(chunks)
assert hashlib.sha256(unpacked).hexdigest() == (
    "c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd"
)
Path("unpacked.bin").write_bytes(unpacked)
```

### Reproduce the static checks

After unpacking, use Python 3 and Capstone 5 to run the checkers and regenerate the Thumb coverage census:

```sh
(
    set -e
    for check in analysis/verify_*.py; do
        python3 "$check" unpacked.bin
    done
    python3 analysis/map_firmware.py unpacked.bin --thumb
)
```

The checkers read the unpacked image and do not execute or flash firmware. The Thumb census only counts paths reachable from the script's selected seeds, not every recovered or executable instruction.

## Platform and build

- Build target: Bestechnic `best1502p` (ARMv8-M Thumb code with `MSPLIM` and FPU setup, CP support, a separate `sensor_hub` image and a second DAC setup routine). The exact retail chip suffix is not established by the build tag.
- Bluetooth manufacturer ID: `688` (`0x02B0`, Bestechnic)
- RTOS: Keil `RTX V5.5.1` (`KERNEL=RTX5`)
- **Project and integration:** The image contains `Realme Bach` and Tonly module identifiers. Those identify the project and Tonly code, not the contractual ODM relationship by themselves.
- Build info: `SW_VER=1.1.0.90`, `BUILD_DATE=Jul 28 2026 16:38:59`, `REV_INFO=5dd27352-dirty:best1502p`

## Audio codecs

A2DP sink capability descriptors sit at unpacked offset `0x209ebc`. The table contains no LDAC or aptX capability descriptor; neither codec was identified in the static review.

| Codec | Offset | Raw capability bytes | Limits and flags |
| --- | --- | --- | --- |
| LHDC 5.0 (`0x4C35`) | `0x209ec0` | `3a 05 00 00 35 4c 35 06 11 f7 80` | `44.1 / 48 / 96 / 192 kHz`, `16 / 24-bit`, up to `1000 kbps` (`5 ms` frames); `LLESS48K`, `LLESS96K`, `LLESS24BIT`, `LLESS_RAW`, `LL`, `META`, `JAS`, `AR` |
| LHDC v3/v4 (`0x4C33`) | `0x209ecc` | `3a 05 00 00 33 4c 3d c1 a1` | `44.1 / 48 / 96 kHz`, `16 / 24-bit`, up to `900 kbps`; `LL`, `LLAC` (`BES-LLAC-4.0.7`) |
| AAC-LC | `0x209ed8` | `80 01 8c 84 00 00` | `44.1 / 48 kHz`, mono/stereo, VBR, max `262144 bps` (~`262 kbps`) |
| SBC | `0x209ebc` | `3f ff 02 27` | `44.1 / 48 kHz`, bitpool `2–39` (~`251 kbps` at 44.1 kHz or `273 kbps` at 48 kHz, with Joint Stereo, 16 blocks and 8 subbands) |

- **LHDC 5.0:** The owner reports testing lossless without success. The [stock decoder wiring](docs/lhdc-lossless.md) traces the advertised feature into buffer allocation, not selection of a separate decoder. No lossless decoder connection was found in the inspected path; that is not proof of global code absence.
- HFP / SCO calls: CVSD (8 kHz), mSBC (16 kHz), plus an LC3 SWB hook (`bt_callback_cfg_hfp_support_lc3_swb_en`). The LC3 SWB default flag is clear in this image. LE Audio streaming was not verified; BLE services alone do not establish it.
- [Voice recording](docs/voice-audio.md): a verified mono PCM path feeds an Opus encoder without a header and writes to an internal FIFO. This does not establish a transport or availability for every named assistant integration.

## ANC and call ENC

- Hybrid adaptive ANC includes FIR-LMS code in the embedded sensor-hub image, with CP-offload identifiers (`voice_assist_anc_ff_fir_lms_process`, `FIRCHOOSE`, `FIRSWITCH`, `TLANCSETGAIN`) using feedforward (`FF`) and feedback (`FB`) microphones.
- ANC assist routines handle ambient noise adaptation (`voice_assist_noise_adapt_anc_process`), wind detection (`voice_assist_wd_process`), howling detection (`HOWLING_STATUS_INVALID`), and ear-tip leakage testing (`voice_assist_custom_leak_detect_peocess`).
- The stock [call DSP setup](docs/ram1-voice-dsp.md) configures four logical near inputs, one far input and one output. In the [voice graph](docs/voice-module-registry.md), noise suppression can use five incoming spectra and three beamformer outputs. The [CP0 model label](docs/cp-model-map.md) includes `3MIC_VPU`; those names and stream IDs do not identify the physical sensor behind each channel.

## Sound, sensors, and connectivity

- [Spatial audio](docs/spatial-audio.md): the A2DP PCM path calls the surround stage, with a sample-rate gate and a delayed enable. This is separate from the stubbed factory toggles. No head-tracking path was identified.
- Personalized sound: Oplus/Realme AEQ modules — Hearing Detection (`OPLUS_REALME_HD_V2.6.5`), Hearing Compensation (`OPLUS_REALME_HC_V2.6.5`), and Ear Canal Detection (`OPLUS_REALME_AEQ_V2.2.12`). The [signal-path audit](docs/hearing-and-ear-scan.md) separates the local tone test from the ear scan synchronized between buds.
- EQ and dynamics: multi-band parametric IIR EQ (`PEAK`, `LOWSHELF`, `HIGHSHELF`, `BANDPASS`, `LOWPASS`, `HIGHPASS`, `NOTCH`). The [DRC implementation and its Elevoc preset](docs/audio-gain.md) do not prove that the music path always uses compression. The factory bass toggle names point to stubs; they do not prove a user-facing toggle path.
- Sensors and controls: BES capacitive sensor (`CAPSENSOR`) for touch (`TOUCHSET`), [gesture settings and volume slide](docs/gesture-settings.md) (`GETSLIDE`), and [in-ear wear detection](docs/capsensor.md) (sensor codes 23/24); NTC thermal monitoring (`NTCTEMP`); and [case-related input](docs/peripherals.md) and voltage telemetry.
- Connectivity: BES IBRT TWS with role switching (`ROLESW`), [dual-device multipoint](docs/multipoint.md) (`bt_callback_is_support_multipoint_ibrt`), [A2DP buffering and a post-chopping timer](docs/a2dp-latency-factor.md) (`SET_LATENCYFACTOR`; not proof of a functioning low-latency mode), and Google Fast Pair / finding-related code. The factory `FINDE` label is not evidence that the consumer finding feature is active.

## License

Original analysis scripts (`analysis/`) and documentation (`docs/`, `README.md`) are licensed under the GNU General Public License v3.0 or later ([LICENSE](LICENSE)). Alternative or commercial licensing terms are available upon request for portions owned by the project author. Please contact [gimgiwer](https://github.com/gimgiwer). The captured OTA firmware binary (`realme Buds Air8 Pro&643&1.1.0.90.bin`) remains the property of its respective copyright holders (realme / OPPO / Bestechnic).

## Русский

Образ штатного OTA-обновления **realme Buds Air 8 Pro 1.1.0.90**. По сведениям автора репозитория, пакет получен из приложения Realme Link на Android. Разбор относится к этому образу, а не ко всем версиям прошивки и ревизиям устройства.

- В [настройках обработки звонков](docs/ram1-voice-dsp.ru.md) заданы четыре логических ближних входа, один дальний и один выход. По [схеме голосового тракта](docs/voice-module-registry.ru.md) шумоподавителю доступны пять входных спектров и три выхода модуля формирования луча. В [подписи модели CP0](docs/cp-model-map.ru.md) есть `3MIC_VPU`, но названия и номера потоков не устанавливают, какой физический датчик стоит за каждым каналом.
- [Карта образа](docs/firmware-map.ru.md): все области файла, таблица загрузки `sensor_hub`, охват анализа Thumb-кода.
- [Разбор прошивки](docs/firmware-analysis.ru.md): загрузка, RTOS, аудиотракт, Bluetooth и периферия.
- [Указатель по байтам](docs/byte-evidence.ru.md): поиск по смещению и статус доказательности. [Снимок покрытия](docs/coverage-report.ru.md) показывает крупнейшие пробелы.
- [Генератор карты](analysis/map_firmware.py) только читает распакованный файл. Проверка не требует наушников.
- [Метаданные кадров A2DP](docs/codec-operations.ru.md) и [LHDC v5 lossless](docs/lhdc-lossless.ru.md): что выбирает штатный тракт декодирования.

Карта охватывает все адреса образа. Это не значит, что каждая функция декомпилирована. Раскройте тему, чтобы посмотреть подробный разбор и проверки.

<details>
<summary>Воспроизведение, A2DP и оверлеи кодеков</summary>

**Воспроизведение, буферы и синхронизация**

- [Диспетчеризация аудио CP](docs/cp-audio.ru.md).
- [Переключение источников multipoint](docs/multipoint.ru.md).
- [Буферизация A2DP](docs/a2dp-latency-factor.ru.md).
- [A2DP: два таймера на 10 секунд с разными задачами](docs/xip-a2dp-two-timer-state.ru.md).
- [Запуск аудио: таймер и точные маски готовности](docs/xip-audio-trigger-timer.ru.md).
- [Синхронизация воспроизведения](docs/playback-clock.ru.md).
- [Запуск и остановка A2DP](docs/stream-lifecycle.ru.md).
- [PCM: расчёт периода полубуфера и сравнение со счётчиком](docs/xip-stream-half-buffer-timing.ru.md).
- [Блокировки при синхронизации воспроизведения и арифметика ПИД](docs/xip-playback-sync-records.ru.md).
- [Анализ аудио: почему при значении 1 000 таймер не запускается](docs/xip-audio-analysis-timer.ru.md).
- [Синхронизация воспроизведения: история и входы ПИД](docs/xip-playback-difference-history.ru.md).
- [Музыка и звонки: локальные счётчики интервалов](docs/xip-local-audio-interval-counters.ru.md).
- [Две разности отсчётов при синхронизации воспроизведения](docs/xip-playback-clock-differences.ru.md).
- [Дробный шаг частоты для воспроизведения и записи](docs/xip-codec-fractional-step.ru.md).

**Общий звуковой тракт, SBC и AAC**

- [Передача PCM из декодера](docs/codec-pcm.ru.md).
- [Резидентный диспетчер аудио CP](docs/cp-resident-audio.ru.md).
- [Таблицы данных кодеков](docs/codec-data-map.ru.md).
- [Литералы и начальные данные аудиотракта CP](docs/cp-resident-data.ru.md).
- [Данные оверлеев SBC и AAC](docs/sbc-aac-data.ru.md).
- [Штатные аудиофункции SBC и AAC](docs/sbc-aac-kernels.ru.md).
- [Рабочая запись PCM и заголовок выхода SBC](docs/sbc-pcm-work-record.ru.md).
- [Подготовка PCM на выходе AAC](docs/aac-pcm-local-staging.ru.md).
- [Выход AAC: два способа подсчёта байтов PCM](docs/aac-pcm-info-bridge.ru.md).

**LHDC и LLAC: слот 6**

- [Таблицы синтеза LLAC](docs/cp6-coefficients.ru.md).
- [Границы кода DSP LLAC](docs/cp6-dsp-code.ru.md).
- [Преобразование восьми пар и округление в LLAC](docs/cp6-radix8-butterfly.ru.md).
- [Этап LLAC из 15 пар: выходы 0, 5 и 10](docs/cp6-radix15-third-harmonics.ru.md).
- [Этап LLAC из 15 пар: выходы 3, 6, 9 и 12](docs/cp6-radix15-fifth-harmonics.ru.md).
- [Этап LLAC из 15 пар: остальные восемь выходов и полная сверка](docs/cp6-radix15-mixed-outputs.ru.md).
- [LLAC: полное преобразование 120 пар и порядок выходов](docs/cp6-r120-joined-transform.ru.md).
- [Повороты вокруг преобразования 120 пар в LLAC](docs/cp6-r120-rotation-wrapper.ru.md).
- [Преобразование десяти пар в 110-точечной ветви LLAC](docs/cp6-radix10-butterfly.ru.md).
- [Суммирование одиннадцати пар в ветви LLAC](docs/cp6-radix11-butterfly.ru.md).
- [110-точечное преобразование LLAC и порядок выходов](docs/cp6-r110-joined-transform.ru.md).
- [Повороты LLAC и ортонормированное косинусное преобразование IV типа](docs/cp6-generated-rotation-replay.ru.md).
- [Порядок перекрытия LLAC с синтетическими весами](docs/cp6-window-history-composition.ru.md).
- [LLAC: две плоскости выхода и итоговая упаковка отсчётов](docs/cp6-llac-pcm-output-replay.ru.md).
- [Потребители числовых таблиц LLAC](docs/cp6-numeric-tables.ru.md).
- [Состояние и коэффициенты синтеза LLAC](docs/cp6-synthesis-state.ru.md).
- [Арифметика LLAC после преобразования](docs/cp6-post-transform-math.ru.md).
- [LLAC: проверка соседних отсчётов спектра и отложенная запись](docs/cp6-spectral-neighborhood-fill.ru.md).
- [LLAC: заполнение спектра и последующее усиление](docs/cp6-spectral-fill-gain-join.ru.md).
- [LLAC: обёртка возведения в степень в RAM2](docs/ram2-cp6-power-wrapper.ru.md).
- [Спектральное масштабирование LLAC](docs/cp6-spectral-scale-reconstruction.ru.md).
- [RAM2: расчёт степени десяти в CP6 и CP0](docs/ram2-base10-power-core.ru.md).
- [Локальная подготовка отсчётов LLAC](docs/cp6-local-sample-staging.ru.md).
- [Интерполяция показательной функции огибающей на CP6](docs/cp6-envelope-exponent-interpolation.ru.md).
- [Огибающая LLAC: коэффициенты синуса со знаком и слитные суммы](docs/cp6-envelope-trig-basis.ru.md).
- [LLAC: 16 узлов огибающей и обратное косинусное преобразование](docs/cp6-envelope-knot-cosine-composition.ru.md).
- [LLAC: от узлов огибающей к линейному усилению](docs/cp6-envelope-knot-to-linear-gain.ru.md).

**LHDC v5: слот 8**

- [Данные штатного DSP LHDC v5](docs/cp8-data-map.ru.md).
- [Штатные ядра DSP LHDC v5](docs/cp8-dsp-code.ru.md).
- [Расчёт и округление поворотных множителей LHDC v5](docs/cp8-generated-twiddles.ru.md).
- [Данные и операции LHDC v5 с фиксированной точкой](docs/cp8-fixed-point-detail.ru.md).
- [LHDC v5: подготовка показателя и расчёт усиления](docs/cp8-conditioned-exponential-gain.ru.md).
- [LHDC v5: адаптивный шаг группы до сглаживания](docs/cp8-group-step-recurrence.ru.md).
- [Преобразование выходных данных LHDC v5](docs/cp8-local-audio-math.ru.md).
- [Заполнение пропусков в спектре LHDC v5](docs/cp8-spectral-zero-run-fill.ru.md).
- [LHDC v5: спектральное умножение Q20 и остаток блока](docs/cp8-spectral-q20-products.ru.md).
- [Коэффициенты окна синтеза на CP8](docs/cp8-window-coefficient-quantization.ru.md).
- [Вращения и повторное использование буферов синтеза LHDC v5](docs/cp8-synthesis-rotations.ru.md).
- [Перекрытие блоков в LHDC v5](docs/cp8-overlap-reconstruction.ru.md).
- [Вторая локальная ветка перекрытия LHDC v5](docs/cp8-synthesis-overlap-alternative.ru.md).

**Этапы преобразования LHDC v5 и численные проверки**

- [Масштабирование пяти входов и округление в LHDC v5](docs/cp8-radix5-input-normalization.ru.md).
- [Симметричные выходы этапа по основанию 5 в LHDC v5](docs/cp8-radix5-symmetric-outputs.ru.md).
- [Объединение трёх групп и знаковые сдвиги в LHDC v5](docs/cp8-radix3-combination.ru.md).
- [Последние этапы БПФ по основанию 4 в LHDC v5](docs/cp8-radix4-final-combination.ru.md).
- [Сверка LHDC v5 с прямым 240-точечным преобразованием](docs/cp8-r240-numeric-check.ru.md).
- [Преобразование LHDC v5 с восстановленными коэффициентами](docs/cp8-r240-twiddle-replay.ru.md).
- [Объединения по три в LHDC v5 при длине 120 и 480](docs/cp8-three-way-merges.ru.md).
- [Попарное объединение в LHDC v5 при длине 120 и 480](docs/cp8-radix2-combination.ru.md).
- [Объединения по четыре в LHDC v5 при длине 120 и 480](docs/cp8-outer-radix4-merges.ru.md).
- [LHDC v5: полная сверка трёх размеров преобразования](docs/cp8-joined-transforms.ru.md).
- [Подготовка преобразования LHDC v5: множители и длины](docs/cp8-transform-factor-cursors.ru.md).
- [Синтез LHDC v5 и косинусное преобразование IV типа](docs/cp8-real-synthesis-dct.ru.md).
- [Обратное преобразование и перекрытие двух блоков LHDC v5](docs/cp8-imdct-overlap.ru.md).
- [LHDC v5: квантованный выход и исходная история перекрытия](docs/cp8-quantized-overlap-replay.ru.md).
- [LHDC v5: представление выходных данных и порядок каналов](docs/cp8-pcm-output-layout.ru.md).
- [LHDC v5: от квантованных слов к каналам PCM](docs/cp8-quantized-pcm-lane-join.ru.md).
- [LHDC v5: раздельная история перекрытия каналов](docs/cp8-overlap-lane-history.ru.md).
- [LHDC v5: подготовка промежуточного буфера PCM](docs/cp8-pcm-staging-prefill.ru.md).

</details>

<details>
<summary>Эквалайзер, усиление и пространственный звук</summary>

**Проверка и коррекция слуха**

- [Слуховой тест и сканирование уха](docs/hearing-and-ear-scan.ru.md).
- [Компенсация слуха: пределы усиления и выбор класса](docs/xip-hearing-compensation-gain-policy.ru.md).
- [Синтез и изменение громкости тестового тона](docs/xip-hearing-tone-renderer.ru.md).
- [Спектр и усреднение при сканировании уха](docs/xip-ear-scan-spectrum.ru.md).
- [Сканирование уха: сглаживание и проверка знаков](docs/xip-ear-scan-spectrum-smoothing.ru.md).
- [Сканирование уха: границы частоты, усиления и добротности](docs/xip-ear-scan-local-eq-row-limits.ru.md).
- [Сканирование уха: сортировка и совпадения](docs/xip-ear-scan-local-row-ordering.ru.md).
- [Сканирование уха: отбор участков для коррекции](docs/xip-ear-scan-local-run-candidates.ru.md).
- [Верхняя область ОЗУ: вещественное БПФ и зеркальные пары](docs/upper-ram-real-fft-forward-fold.ru.md).
- [Коррекция слухового профиля в эквалайзере воспроизведения](docs/hearing-compensation-playback-eq.ru.md).
- [Коэффициенты полочных фильтров коррекции слуха](docs/hearing-compensation-shelf-coefficients.ru.md).

**Эквалайзер и пространственный звук**

- [Установка коэффициентов EQ](docs/eq-installation.ru.md).
- [Добавление шести полос эквалайзера и пределы усиления](docs/xip-playback-six-band-overlay.ru.md).
- [Опорный профиль эквалайзера и поправка усиления](docs/xip-playback-eq-reference-preset.ru.md).
- [Подготовка коэффициентов EQ](docs/eq-coefficients.ru.md): структура параметров, лимит полос и блоки коэффициентов.
- [Вычисление синуса и косинуса для эквалайзера](docs/xip-f32-eq-trig-kernels.ru.md).
- [Приведение аргумента в ветви эквалайзера с binary32](docs/xip-f32-medium-angle-reduction.ru.md).
- [Динамический эквалайзер типа 8: все пять коэффициентов](docs/xip-type8-eq-coefficients.ru.md).
- [Типы эквалайзера 9 и 10: округление коэффициентов](docs/xip-type9-type10-eq-coefficients.ru.md).
- [Порядок вычисления отсчётов и состояние динамического эквалайзера](docs/upper-ram-deq-output-biquad.ru.md).
- [Уровни и состояние отдельных полос динамического эквалайзера](docs/upper-ram-deq-band-analysis.ru.md).
- [Начальные усиления и коэффициенты огибающей динамического эквалайзера](docs/xip-deq-setup-envelope-coefficients.ru.md).
- [Динамический эквалайзер: размеры и время жизни буферов](docs/xip-playback-deq-workspaces.ru.md).
- [Динамический эквалайзер: фильтры анализа и общая история](docs/xip-deq-analysis-band-constructor.ru.md).
- [Динамический эквалайзер: от синтетического входа до фильтрации](docs/deq-synthetic-numeric-chain.ru.md).
- [Выход динамического эквалайзера в 16- и 24-битном PCM](docs/deq-synthetic-pcm-output.ru.md).
- [Данные аудиотракта в конце XIP](docs/xip-audio-tail.ru.md).
- [Уровень и сглаживание усиления динамического эквалайзера](docs/xip-dynamic-eq-gain-update.ru.md).
- [Смешивание и отключение динамического эквалайзера](docs/ram2-playback-dynamic-eq-blend.ru.md).
- [Выбор и дублирование каналов динамического эквалайзера](docs/ram2-playback-eq-lane-adapter.ru.md).
- [Пространственная обработка PCM](docs/spatial-audio.ru.md).
- [Пространственный звук: линии задержки и обратная связь](docs/xip-spatial-delay-rings.ru.md).
- [Пространственный звук: фильтр перед линиями задержки](docs/xip-spatial-delay-prefilter.ru.md).
- [Пространственный звук: смешивание пар линий задержки](docs/xip-spatial-delay-pair-mix.ru.md).
- [Пространственный звук: какие буферы очищаются при переключении](docs/xip-spatial-transition-clears.ru.md).
- [Пространственный КИХ: выделение и освобождение буферов](docs/xip-spatial-fir-workspace-lifetime.ru.md).
- [Пространственный звук: два блока через линии задержки](docs/xip-spatial-delay-block-replay.ru.md).
- [Пространственный звук: ёмкость буферов и порядок каналов](docs/xip-spatial-delay-scratch-lifetime.ru.md).
- [Смешивание и масштабирование стереоканалов](docs/xip-spatial-lane-transition.ru.md).
- [Плавное смешивание стереосигнала и расширение при высокой частоте](docs/xip-spatial-transition-control.ru.md).
- [Обработка тихого сигнала](docs/quiet-routing.ru.md).

**Усиление и параметры преобразователей**

- [Громкость и DRC](docs/audio-gain.ru.md).
- [Кривые усиления PCM и счётчик шагов](docs/xip-pcm-gain-curves.ru.md).
- [Децибелы, линейное усиление и отключение звука](docs/xip-playback-db-linear-gain.ru.md).
- [Преобразование усиления записи, основного выхода и DAC2](docs/xip-codec-gain-quantizers.ru.md).
- [Уровень воспроизведения и коэффициенты огибающей](docs/xip-playback-level-envelope.ru.md).
- [Программное усиление от обработчика до отсчётов PCM](docs/xip-playback-software-gain-route.ru.md).
- [Усиление PCM в раздельных каналах данных](docs/xip-pointer-array-pcm-gain.ru.md).
- [Воспроизведение: основной и дополнительный слоты усиления](docs/xip-playback-gain-handle-lifecycle.ru.md).
- [Логарифм и экспонента в регулировке усиления PCM](docs/ram2-pcm-log-exp.ru.md).
- [Выбор ЦАП и частоты воспроизведения](docs/xip-playback-dac-rate-paths.ru.md).
- [Проверка смещения ЦАП и усиление при воспроизведении](docs/xip-playback-dc-compensation.ru.md).
- [Ступени аналогового усиления и цифровая компенсация](docs/xip-analog-input-gain-balance.ru.md).
- [Маски входов и порядок каналов захвата](docs/xip-input-path-config.ru.md).

**Буферы PCM и передискретизация**

- [Обратные вызовы тайминга воспроизведения](docs/xip-playback-clock-logic.ru.md).
- [Локальный ресемплинг в RAM2](docs/ram2-resample-recurrence.ru.md).
- [RAM2: прореживание четырёх каналов и порядок округления](docs/ram2-four-lane-decimator-replay.ru.md).
- [Чтение локального кольца PCM](docs/xip-local-pcm-worker.ru.md).
- [Захват голоса: допуск блока и позиции в кольце PCM](docs/xip-voice-pcm-capture-admission.ru.md).
- [Локальный буфер PCM: запись, переход через конец и сброс](docs/upper-ram-voice-pcm-ring-append.ru.md).
- [RAM2: повторение отсчётов перед фильтрацией](docs/ram2-rate-expansion.ru.md).
- [Позиция в кольцевом аудиобуфере по снимку RAM2](docs/ram2-audio-ring-position.ru.md).
- [Локальная аудиообработка в XIP](docs/xip-local-audio-math.ru.md).

**Состояние звукового тракта и функции в ОЗУ**

- [Аудиофункции верхней RAM](docs/upper-ram-audio.ru.md).
- [Пространственный КИХ: обратный порядок коэффициентов и история блоков](docs/upper-ram-spatial-fir-block.ru.md).
- [Пространственный звук: фильтрация и прореживание при высокой частоте](docs/xip-spatial-high-rate-decimation.ru.md).
- [Речевые и тактовые функции RAM1](docs/ram1-audio.ru.md).
- [Частота при запуске: запросы и таймер](docs/xip-boot-clock-request.ru.md).
- [Данные реестров аудиомодулей](docs/init-audio-state.ru.md).
- [Аудиоструктуры конечного участка RAM2](docs/ram2-final-audio.ru.md).
- [Локальные состояния и функции аудио в XIP](docs/xip-audio-state-islands.ru.md).
- [Эквалайзер звонков: 14 активных и 26 свободных позиций](docs/xip-call-playback-eq-template.ru.md).
- [Начальное состояние аудио и интерфейса](docs/init-sound-state.ru.md).

</details>

<details>
<summary>Звонки, обработка речи и CP0</summary>

**Тракт звонка и передача PCM**

- [Аудиотракт звонков](docs/call-audio.ru.md).
- [Таймеры местного сигнала вызова и их отмена](docs/xip-local-ringtone-timers.ru.md).
- [Рабочая память mSBC и CVSD: выделение и освобождение](docs/xip-call-codec-workspaces.ru.md).
- [PCM звонков: два преобразователя частоты для 8 кГц](docs/xip-call-plc-resampler-pair.ru.md).
- [Списки голосовых модулей и порядок настроек](docs/voice-module-registry.ru.md).
- [Преобразование голосового PCM на MCU](docs/main-voice-pcm-adapter.ru.md).
- [Порядок каналов PCM звонка при передаче в RAM1](docs/ram1-voice-pcm-handoff.ru.md).
- [Ключи входов и выхода голосового тракта](docs/xip-voice-graph-interface.ru.md).
- [Вывод PCM для звонков на MCU](docs/main-call-pcm-output.ru.md).
- [Локальное усиление PCM для звонков](docs/main-call-gain-processing.ru.md).
- [Готовность звонкового тракта и подготовка PCM](docs/main-call-playback-readiness.ru.md).

**Маршрутизация и порядок вызовов**

- [Буферы и связи между модулями обработки звонков](docs/xip-voice-route-buffers.ru.md).
- [Связи формирования луча и шумоподавления на CP0](docs/cp0-voice-route-rows.ru.md).
- [Вектор фаз формирования луча на CP0](docs/cp0-beamformer-phase-vector.ru.md).
- [Комплексные веса и выход формирования луча на CP0](docs/cp0-beamformer-complex-output.ru.md).
- [Замена выходов и дополнение спектра на CP0](docs/cp0-beamformer-output-routing.ru.md).
- [Сглаживание мощности и выбор альтернативного спектра на CP0](docs/cp0-beamformer-alternate-selection.ru.md).
- [Формирователь луча CP0: 32 ненулевых веса](docs/cp0-beamformer-control-taper.ru.md).
- [Порядок вызовов в голосовом тракте и преобразование в PCM](docs/xip-voice-process-order.ru.md).
- [Передача речевого блока и порядок обработки на CP0](docs/cp0-voice-frame-dispatch.ru.md).
- [Речь на CP0: метки входов, длина кадра и размер преобразования](docs/cp0-voice-init-geometry.ru.md).
- [Речевые модули CP0: объекты и привязка обработчиков](docs/cp0-voice-module-construction.ru.md).
- [Постфильтр CP0: 16 запросов рабочей памяти](docs/cp0-postfilter-workspace-layout.ru.md).
- [Размеры рабочих областей голосового тракта](docs/voice-workspace-sizing.ru.md).
- [Функции голосового DSP в RAM1](docs/ram1-voice-dsp.ru.md).
- [Формирование луча: пять штатных параметров и их применение](docs/cp0-beamformer-stock-parameters.ru.md).

**Обработка речевого сигнала**

- [Усиление и фильтр высоких частот на голосовом входе](docs/xip-input-plugin-process.ru.md).
- [История и определение звуковой обстановки](docs/xip-voice-scene-analysis.ru.md).
- [Речь: два применения одного показателя степени блока](docs/cp0-voice-block-exponent-join.ru.md).
- [Преобразование форматов речевых отсчётов](docs/xip-voice-format-conversion.ru.md).
- [Входные каналы оконного преобразования Фурье](docs/xip-voice-stft-analysis-module.ru.md).
- [Опорный спектр и выбор остатка на CP0](docs/cp0-cross-spectrum-cancellation.ru.md).
- [Эхоподавление на CP0: повторное использование оценок](docs/cp0-lec-two-frame-cancellation.ru.md).
- [Эхоподавление в звонках: опорный уровень и условие обновления](docs/xip-lec-reference-update-gate.ru.md).
- [Обратное преобразование и перекрытие речевых блоков](docs/xip-stft-synthesis-lanes.ru.md).
- [Плавная смена профилей голосового эквалайзера](docs/xip-multi-eq-transitions.ru.md).
- [Усиление и сглаживание в компрессоре для звонков](docs/xip-call-drc-gain.ru.md).
- [Эхоподавление в sensor_hub](docs/sensor-aec.ru.md).
- [Эхоподавление на датчике: спектральный прогноз](docs/sensor-aec-spectral-synthesis.ru.md).
- [Эхоподавление на датчике: порядок обновления коэффициентов](docs/sensor-aec-weight-update-order.ru.md).
- [Захват и кодирование речи](docs/voice-audio.ru.md).

**Код и данные CP0**

- [Код модулей слота CP 0](docs/cp0-code.ru.md).
- [Порядок запуска слоёв CP0 и перенос истории](docs/cp0-layer-run-state.ru.md).
- [Границы данных модели CP](docs/cp-model-map.ru.md).
- [Библиотечные участки слота CP 0](docs/cp0-tail.ru.md).
- [Аудиофункции базового оверлея CP](docs/cp0-audio-utilities.ru.md).
- [Функции голосовой обработки в верхней RAM](docs/upper-ram-voice-init.ru.md).
- [Сброс буферов голосового DSP](docs/xip-voice-buffer-reset.ru.md).

**Арифметика DSP**

- [БПФ на CP0: настройка, упаковка и масштабирование](docs/cp0-audio-transform.ru.md).
- [Вещественное БПФ на CP0: зеркальные пары и крайние частоты](docs/cp0-real-fft-mirror-fold.ru.md).
- [БПФ на CP0: перестановка комплексных пар](docs/cp0-fft-pair-permutation.ru.md).
- [БПФ на CP0: первый комплексный этап по основанию 4](docs/cp0-fft-first-radix4-stage.ru.md).
- [БПФ на CP0: этапы с разным шагом и слитные операции поворота](docs/cp0-fft-strided-radix4-stage.ru.md).
- [БПФ на CP0: проверка прямого и обратного преобразований](docs/cp0-real-fft-forward-inverse.ru.md).
- [БПФ на CP0: вычисление коэффициентов по алгоритму прошивки](docs/cp0-fft-stock-coefficient-generation.ru.md).
- [Речь на CP0: проверка двух последовательных окон](docs/cp0-voice-stft-two-hop-replay.ru.md).
- [Вычисления голосового DSP на CP0](docs/cp0-voice-nominal-math.ru.md).
- [Среднеквадратичные значения и отношения в четырёх полосах CP0](docs/cp0-ratio-smoothing.ru.md).
- [Настройка речи на CP0: пересчёт коэффициентов усиления и мощности](docs/cp0-voice-setup-scalar-maps.ru.md).
- [Постфильтр CP0: модули опорного спектра и входы полос](docs/cp0-postfilter-reference-band-input.ru.md).
- [Постфильтр CP0: штатные входы усиления и центры полос](docs/cp0-postfilter-stock-gain-maps.ru.md).
- [Постфильтр CP0: повторное использование буфера для расчёта мощности](docs/cp0-postfilter-fused-power-workspace.ru.md).
- [Интерполяция усиления по частотным отсчётам CP0](docs/cp0-band-gain-interpolation.ru.md).
- [Локальное восстановление PCM на CP0](docs/cp0-local-audio-math.ru.md).
- [Литералы голосовых фильтров CP0](docs/cp0-voice-filter-literals.ru.md).
- [Спектральные операции голосового CP0](docs/cp0-voice-bin-kernels.ru.md).
- [Объединение голоса на CP0: два отношения и управление фазой](docs/cp0-voice-fusion-history-control.ru.md).
- [Постфильтр CP0: сглаживание 40 спектральных групп](docs/cp0-postfilter-run-smoothing.ru.md).
- [Постфильтр CP0: расчёт усиления для двух групп спектра](docs/cp0-postfilter-run-gain-curves.ru.md).
- [Комплексная постфильтрация на CP0](docs/cp0-complex-audio-gain.ru.md).
- [Скалярный выход и необязательное восстановление фазы на CP0](docs/cp0-complex-phase-restoration.ru.md).
- [Логарифмы модулей и порядок источников CP0](docs/cp0-voice-log-magnitude.ru.md).

**Статистики речи и оценки уровней на CP0**

- [Обновление голосовых статистик CP0](docs/cp0-voice-statistic-update.ru.md).
- [Усреднение и округление при запуске CP0](docs/cp0-anf-startup-average.ru.md).
- [Адаптация двух оценок уровня на CP0](docs/cp0-anf-dual-level-adaptation.ru.md).
- [Порог выбора между двумя сравнениями уровней на CP0](docs/cp0-anf-level-comparison.ru.md).
- [Последовательные решения и сброс уровней на CP0](docs/cp0-anf-decision-streaks.ru.md).
- [Локальная арифметика анализа голоса на CP0](docs/cp0-voice-analysis-arithmetic.ru.md).
- [Спектральные средние и восстановление сигнала на CP0](docs/cp0-local-spectral-reduction.ru.md).
- [Спектральная статистика CP0 и условие сброса](docs/cp0-spectral-normalization.ru.md).

**Квантование, функции активации и рабочая память**

- [Арифметика сигмоиды и tanh с выходом int16 на CP0](docs/cp0-quantized-activation.ru.md).
- [Рабочая память обработки речи и копирование с перекрытием в STFT](docs/ram1-voice-work-and-overlap-copy.ru.md).
- [Группы PReLU и знаковое квантование на CP0](docs/cp0-prelu-quantization.ru.md).
- [Масштабирование и преобразование QCVT на CP0](docs/cp0-qcvt-conversion.ru.md).
- [Вызовы функций активации и возвращаемые значения CP0](docs/cp0-activation-dispatch.ru.md).

</details>

<details>
<summary>Голосовой DSP: 18 операторов в прошивке</summary>

[Таблица операторов](docs/init-audio-state.ru.md#указатель-операторов) связывает 18 имён с идентификаторами и конструкторами. В отдельно проверенном списке регистрации CP только четыре записи: CONV1, RESHAPE, GRU и VMUL. Наличие оператора в прошивке не доказывает, что наушники его вызывают.

- [Общий конструктор CONV1 и DCNN1_X](docs/cp0-conv1-operator.ru.md).
- [GRU: последовательность обновления вентилей и состояния](docs/cp0-gru-operator.ru.md).
- [RESHAPE и VMUL в слоте 0](docs/cp0-reshape-vmul.ru.md).
- [Оператор среднего квадрата и его конструктор](docs/xip-mean-square-operator.ru.md).
- [MEAN: усреднение нескольких входных буферов](docs/xip-mean-operator.ru.md).
- [ADD: масштабирование и знаковый результат](docs/xip-add-operator.ru.md).
- [CHUNK: разбиение выходных данных](docs/xip-chunk-operator.ru.md).
- [CONCAT: способы объединения данных](docs/xip-concat-operator.ru.md).
- [FEATNORM: нормализация по среднеквадратичному значению строки](docs/xip-feature-normalization.ru.md).
- [DEPTH_CONV1: настройка и передача данных на вычисление](docs/xip-depth-conv1-operator.ru.md).
- [LAYER_NORM2: статистика по строкам](docs/xip-layer-normalization.ru.md).
- [FC: размещение входных и выходных данных](docs/xip-fc-operator.ru.md).
- [LSTM: настройка и локальное состояние](docs/xip-lstm-operator.ru.md).
- [B_GRU: настройка и локальное состояние](docs/xip-bgru-operator.ru.md).
- [DSTCN_DSCNN: настройка и проход по кадрам](docs/xip-dstcn-dscnn-operator.ru.md).
- [TCN: настройка и проход по кадрам](docs/xip-tcn-operator.ru.md).

</details>

<details>
<summary>ANC, ветер, утечка и классификация шума</summary>

**Регистрация, частоты и конфигурация**

- [Восемь модулей ANC: маски настройки и частоты обработки](docs/assist-registration.ru.md).
- [Помощники ANC: проверка частоты и группы входов](docs/xip-assist-rate-dispatch.ru.md).
- [Запуск и спектральный анализ основного модуля ANC](docs/xip-anc-assist-core.ru.md).
- [Конфигурация ANC: разобранные поля и пробелы](docs/assist-config-coverage.ru.md).
- [Общие поля настройки ANC и условия обработки](docs/xip-anc-assist-config-prefix.ru.md).
- [Частичные обновления перед полным копированием конфигурации](docs/xip-anc-assist-update-copy.ru.md).
- [Метки локальных потоков ANC и аудио в XIP](docs/xip-anc-worker-labels.ru.md).

**Локальные обработчики ветра, утечки и шума**

- [Обработчики шума и ветра на MCU](docs/main-anc-event-consumers.ru.md).
- [Обработчики ветра и KWS: маски и PCM](docs/xip-wd-kws-local-callbacks.ru.md).
- [PNC и расчёт утечки в custom_leak_detect](docs/xip-pnc-custom-leak-assist.ru.md).
- [Обработчик утечки FIR и его флаг настройки](docs/xip-fir-anc-leak-assist.ru.md).
- [Настройка анализа шума и поля результата](docs/xip-noise-assist-setup.ru.md).
- [Пороги шума, период опроса и взвешенная оценка](docs/xip-noise-assist-score.ru.md).
- [Выбор параметров для ветра и утечки](docs/xip-anc-assist-leak-wd-config.ru.md).

**Опорный сигнал и состояние усиления**

- [Опорный сигнал: обработчик, число отсчётов и частота](docs/xip-pilot-reference-callback.ru.md).
- [Задержка опорного сигнала и пороги тренда](docs/xip-anc-assist-pilot-config.ru.md).
- [Модуль ветра: цель и пошаговое обновление](docs/xip-wd-guarded-state-step.ru.md).
- [Фаза опорного сигнала и таблица четверти периода](docs/xip-pilot-quarter-wave.ru.md).
- [Интерполяция опорного сигнала и история фильтра](docs/xip-anc-assist-interpolation.ru.md).

**Обработка FIR и банки коэффициентов**

- [Пять входных каналов и два звена ФВЧ](docs/xip-fir-assist-front-end.ru.md).
- [Банки FIR и выбор частоты для ANC assist](docs/xip-dsp-coefficient-banks.ru.md).
- [Обработка КИХ и история ANC assist](docs/xip-assist-fir-processing.ru.md).
- [Фазы интерполяции КИХ и история отсчётов](docs/xip-assist-fir-interpolation.ru.md).

**Усиление и коэффициенты фильтров**

- [Таблица усиления ANC и выбор пары значений](docs/xip-anc-local-gain-lookup.ru.md).
- [Банки БИХ-фильтров ANC и единичные секции](docs/xip-anc-iir-bank-preparation.ru.md).
- [Записи режимов ANC и маски присутствия](docs/xip-anc-mode-records.ru.md).
- [Банки усиления ANC и нарастание за 512 шагов](docs/xip-anc-gain-banks.ru.md).
- [Затухание ANC и сброс позиции во всех банках](docs/xip-anc-fade-and-slot-reset.ru.md).
- [Очередь ANC: пять внутренних ветвей обработки](docs/xip-anc-mailbox-dispatch.ru.md).
- [ANC: когда выполняются обе плавные фазы?](docs/xip-anc-mode-transition-matrix.ru.md).
- [Захват ANC: локальная настройка и обработчик результата](docs/xip-anc-local-capture-setup.ru.md).
- [Настройка звука MCPP: пять мьютексов приложения](docs/xip-mcpp-audio-synchronization.ru.md).

**Поток данных и режимы сенсорного ядра**

- [Функции DSP в sensor_hub](docs/sensor-dsp.ru.md): FIR-LMS, детекторы событий и ветра.
- [Кадры и результаты сенсорного DSP](docs/sensor-frame-processing.ru.md).
- [Передача результатов датчиков на MCU](docs/sensor-results.ru.md).
- [Таблицы ветвления сенсорного DSP](docs/sensor4-modes.ru.md).
- [Константы ANC в sensor_hub](docs/sensor4-anc-constants.ru.md).
- [Таблицы состояний шума, ветра и акустической обратной связи](docs/sensor-event-state-labels.ru.md).

**Классификация на сенсорном ядре**

- [Детекторы событий и ветра](docs/sensor-wind-event.ru.md).
- [Статус ветра во время перехода](docs/sensor-wind-pending-transitions.ru.md).
- [Сглаживание метрики ветра в sensor_hub](docs/sensor-wind-metric-smoothing.ru.md).
- [Тональные пики и четыре условия обнаружения свиста](docs/sensor-tone-peak-classification.ru.md).
- [Пороги шума и счётчики переходов](docs/sensor-noise-transitions.ru.md).
- [Оценка утечки по отношению мощностей](docs/sensor-leak-power-ratio.ru.md).
- [Детектор ближней речи и условие ANC](docs/sensor-near-speech-metric.ru.md).

</details>

<details>
<summary>Сигнальный процессор датчиков, КИХ и анализ спектра</summary>

**Обработчики и расположение данных**

- [Адаптивные коэффициенты FIR](docs/sensor-fir.ru.md).
- [КИХ датчика: какие коэффициенты читает квантователь](docs/sensor-fir-tap-layout-and-raw-quantization.ru.md).
- [КИХ датчика: расчёт отношения мощностей](docs/sensor-fir-power-ratio-report.ru.md).
- [Обработчики сенсорного DSP](docs/sensor-callbacks.ru.md).
- [Оценка Tonly: точные границы между четырьмя эталонами](docs/sensor-tonly-nearest-reference.ru.md).
- [Оценка Tonly: комплексное деление и усреднение логарифмов](docs/sensor-tonly-ratio-aggregation.ru.md).
- [Таблицы преобразований sensor_hub](docs/sensor-tables.ru.md).
- [Диспетчеры библиотеки sensor_hub](docs/sensor0-code.ru.md).
- [Данные сегмента 2 sensor_hub](docs/sensor2-data.ru.md).
- [Колбэки выполнения sensor_hub](docs/sensor0-runtime.ru.md).
- [PCM датчика: три потока и подсчёт отсчётов](docs/sensor-stream-pcm-contract.ru.md).
- [Данные сегмента 5 sensor_hub](docs/sensor5-data.ru.md).
- [Малые записи sensor_hub](docs/sensor-small-records.ru.md).
- [Таблицы DSP и их потребители в sensor_hub](docs/sensor2-dsp-tables.ru.md).

**Передискретизация, ограничения фильтров и локальные вычисления**

- [Вычислительные функции sensor_hub](docs/sensor0-numeric-math.ru.md).
- [Приближения десятичной степени и логарифма для усиления и оценки шума](docs/sensor-base10-approximations.ru.md).
- [Арифметика дециматора PCM в sensor_hub](docs/sensor-decimator-math.ru.md).
- [Повторение отсчётов и порядок фильтрации на сенсорном ядре](docs/sensor-rate-expansion.ru.md).
- [Частотная характеристика передискретизации датчика](docs/sensor-resampler-response.ru.md).
- [Замена секции БИХ на половине частоты дискретизации](docs/sensor-biquad-nyquist-fallback.ru.md).
- [Границы параметров фильтров sensor_hub](docs/sensor-filter-parameter-bounds.ru.md).

**Адаптивные фильтры и обновление состояния**

- [Квантование и состояние FIR в sensor_hub](docs/sensor-fir-quantization.ru.md).
- [КИХ датчика: полная свёртка и сохранённая часть](docs/sensor-fir-coefficient-convolution.ru.md).
- [Подготовка сигнала FIR в sensor_hub](docs/sensor-fir-signal-path.ru.md).
- [КИХ датчика: накопление при обучении и история отсчётов](docs/sensor-training-fir-accumulation.ru.md).
- [Обновление спектрального состояния sensor_hub](docs/sensor-spectral-state-update.ru.md).
- [Спектральная метрика сходимости sensor_hub](docs/sensor-spectral-metric-readout.ru.md).
- [Время обработки и счётчики отчёта сенсорного DSP](docs/sensor-dsp-reporting.ru.md).
- [КИХ датчика: один замер на вызов](docs/sensor-fir-stream-profiler.ru.md).
- [Выбор типа и усиление биквадратного фильтра датчика](docs/sensor-biquad-design.ru.md).
- [Биквадратные секции датчика: полосовые, режекторные и всепропускающие фильтры](docs/sensor-biquad-band-notch-allpass.ru.md).
- [Биквадратные секции датчика: пиковый и полочные фильтры](docs/sensor-biquad-peak-and-shelves.ru.md).
- [Дополнительное усиление в эхокомпенсаторе сенсорного ядра](docs/sensor-aec-optional-gain.ru.md).
- [Получение коэффициентов фильтра из эхокомпенсатора датчика](docs/sensor-aec-tap-extraction.ru.md).
- [Эхокомпенсация: веса секций фильтра](docs/sensor-aec-partition-weights.ru.md).
- [Эхоподавление датчика: обновление весов секций](docs/sensor-aec-adaptive-partition-scales.ru.md).
- [Расположение входов и выходов вещественного БПФ датчика](docs/sensor-real-fft-forward-layout.ru.md).
- [Вещественное БПФ датчика: пары внутренних отсчётов спектра](docs/sensor-real-fft-interior-pairs.ru.md).
- [Упорядоченные обмены и перестановка разрядов БПФ датчика](docs/sensor-fft-permutation.ru.md).
- [Комплексное БПФ датчика: первый этап и 64-точечное ядро](docs/sensor-complex-fft-radix-entry.ru.md).
- [БПФ датчика: ядро по основанию 8 и операции с одним округлением](docs/sensor-complex-fft-radix8-butterfly.ru.md).
- [Комплексное БПФ датчика: проверка преобразования целиком](docs/sensor-complex-fft-composition.ru.md).
- [Счётчики этапов FIR и обновление коэффициентов](docs/sensor-fir-stage-config.ru.md).
- [КИХ датчика: усиление при калибровке и повторная установка цели](docs/sensor-fir-calibrated-gain-replay.ru.md).
- [КИХ датчика: обращение 320 коэффициентов и квантование](docs/sensor-fir-generated-bank-q15.ru.md).
- [Состояние контроллера КИХ и периодичность диагностики](docs/sensor-fir-controller-snapshot.ru.md).

**Рабочие буферы, преобразования и окна**

- [Рабочая память обработки событий и эхокомпенсации](docs/sensor-event-aec-workspaces.ru.md).
- [Эхоподавление датчика: масштабы входа и округление выхода](docs/sensor-aec-capture-numeric-contract.ru.md).
- [План БПФ для событий и расчёт поворотных множителей](docs/sensor-event-fft-plan.ru.md).
- [БПФ датчика: граница чётного участка на этапе по основанию 4](docs/sensor-event-radix4-even-span.ru.md).
- [Мощность оконного сигнала и опорный уровень](docs/sensor-event-window-power.ru.md).
- [Энергия перекрывающихся окон по фазам шага](docs/sensor-window-overlap-energy.ru.md).

</details>

<details>
<summary>Касания, посадка, заряд и кейс</summary>

**Действия пользователя и состояния питания**

- [Назначения жестов](docs/gesture-settings.ru.md).
- [Состояния периферии](docs/peripherals.ru.md).
- [Касания и посадка](docs/capsensor.ru.md).
- [Кейс, установка в гнездо и ношение: фильтрация событий](docs/xip-bud-debounce-timer.ru.md).
- [Временные условия ёмкостных жестов и выбор кандидата](docs/capsensor-gesture-timing.ru.md).
- [Определение посадки: обновление опорных значений и скользящие средние](docs/capsensor-wear-working-differences.ru.md).
- [Определение посадки: медианы короткой и длинной истории](docs/capsensor-wear-median-stability.ru.md).
- [Кандидаты состояния посадки и отдельные счётчики подтверждения](docs/capsensor-wear-persistence.ru.md).
- [Пороги посадки, повторный опрос и вызов обработчика](docs/capsensor-wear-threshold-handoff.ru.md).
- [Ёмкостный датчик: сортировка полей и готовность данных](docs/capsensor-sample-snapshot.ru.md).
- [Определение посадки: две проверки стабильности истории](docs/capsensor-wear-history-stability.ru.md).
- [Маршрутизация кнопочных событий](docs/key-dispatch.ru.md).
- [Подавление дребезга: устойчивые состояния и сбросы](docs/xip-key-debounce-state.ru.md).
- [Передача заряда](docs/battery-reporting.ru.md).
- [Уровень заряда: три отдельных счётчика условий](docs/xip-battery-local-qualification.ru.md).
- [Жесты звонков](docs/call-gestures.ru.md).
- [Звуковые предупреждения о заряде](docs/power-prompts.ru.md).
- [Состояния питания платы](docs/board-power.ru.md).
- [Вход кейса: опрос и подавление повторных событий](docs/xip-case-sample-latch-join.ru.md).
- [Посадка и управление воспроизведением](docs/wear-behavior.ru.md).
- [Управление по датчику ношения: три разных интервала](docs/xip-wear-media-timing.ru.md).

**Начальные значения и записи**

- [Начальные данные ANC и аудиотракта](docs/init-peripherals.ru.md).
- [Начальные записи периферии](docs/init-peripheral-tail.ru.md).
- [Начальные записи аудио и периферии](docs/init-audio-peripheral-state.ru.md).
- [Начальные данные интерфейса и аудио](docs/init-ui-audio-defaults.ru.md).
- [Начальное состояние ёмкостного датчика](docs/capsensor-state-init.ru.md).
- [Начальные значения аудиорегуляторов](docs/init-local-audio-controls.ru.md).

**Измерения, калибровка и таймеры**

- [Базовый уровень и состояние ёмкостного датчика](docs/capsensor-baseline-math.ru.md).
- [Выборки и состояния периферии](docs/peripheral-sampling-state.ru.md).
- [История NTC: исходные отсчёты и классификация температуры](docs/xip-ntc-sample-window.ru.md).
- [Локальное состояние уровня заряда](docs/battery-level-state.ru.md).
- [Уровень заряда: накопитель и целочисленные шаги](docs/xip-battery-gauge-accumulator.ru.md).
- [Отсчёты батареи: среднее по пяти значениям и грубая оценка заряда](docs/xip-battery-sample-window.ru.md).
- [Опрос батареи: один таймер и два запрашиваемых периода](docs/xip-battery-sample-cadence.ru.md).
- [События подключения питания: подтверждение и перезапуск таймера](docs/xip-battery-plug-debounce.ru.md).
- [Локальный переход состояния кейса или ношения](docs/case-and-wear-transition.ru.md).
- [Общая очередь таймеров приложения](docs/xip-app-timer-queue.ru.md).
- [Арифметика калибровки ёмкостного датчика](docs/capsensor-calibration-arithmetic.ru.md).
- [Коррекция кода калибровки ёмкостного датчика](docs/xip-capsensor-adjustment.ru.md).

</details>

<details>
<summary>Голосовые подсказки и управление звуком</summary>


- [Встроенные аудиоподсказки](docs/prompt-assets.ru.md): банки SBC и проверенный каталог ресурсов.
- [Очередь аудиоподсказок](docs/prompt-queue.ru.md).
- [Флаг времени воспроизведения и защитный таймер подсказок](docs/xip-playback-timer-records.ru.md).
- [Записи источников голосовых подсказок](docs/xip-prompt-source-records.ru.md).
- [Локальная настройка воспроизведения подсказок](docs/xip-prompt-playback-config.ru.md).
- [Частота воспроизведения подсказки из 12-байтовой записи](docs/xip-prompt-rate-config.ru.md).
- [Поток подсказок: запуск, затухание и остановка](docs/xip-prompt-stream-lifecycle.ru.md).
- [Завершение затухания PCM: три подходящих прохода](docs/xip-aux-pcm-fade-completion.ru.md).
- [Локальная обработка отсчётов подсказки](docs/xip-prompt-sample-worker.ru.md).
- [Целевое усиление звуковых подсказок](docs/xip-prompt-playback-fade.ru.md).
- [Локальные метки звука и управления](docs/xip-audio-ui-labels.ru.md).

</details>

<details>
<summary>Области памяти и размещение кода</summary>

- [Создание потоков RTOS](docs/rtos-threads.ru.md).
- [Таймеры RTX: сроки, очередь и вызов обработчиков](docs/rtx-timer-callback-queue.ru.md).
- [RTX: записи 21 потока и память для стеков](docs/rtx-thread-descriptor-index.ru.md).
- [Объекты AudioFlinger и имена операций](docs/xip-audioflinger-records.ru.md).
- [Диспетчеризация событий](docs/runtime-dispatch.ru.md).
- [Инициализируемые данные MCU](docs/init-data-map.ru.md).
- [Код и таблицы Main RAM2](docs/ram2-map.ru.md).
- [Приведение аргумента синуса и косинуса в RAM2](docs/ram2-f64-medium-angle-reduction.ru.md).
- [Полиномиальные ядра синуса и косинуса в RAM2](docs/ram2-f64-trig-kernels.ru.md).
- [Таблицы данных основного XIP](docs/xip-tables.ru.md).
- [Таблицы частоты и усиления кодека](docs/xip-layout.ru.md).
- [Таблицы переходов основного XIP](docs/xip-mixed.ru.md).
- [Таблицы Opus после образа sensor_hub](docs/xip-post-sensor.ru.md).
- [Обработчики периферии в XIP](docs/xip-peripheral-dispatch.ru.md).
- [Данные периферии в XIP](docs/xip-peripheral-data.ru.md).
- [Библиотечные функции RAM2](docs/ram2-utilities.ru.md).
- [Штатные вспомогательные функции RAM1](docs/ram1-utilities.ru.md).
- [Литералы периферии в XIP](docs/xip-peripheral-literals.ru.md).
- [Вспомогательные функции в конце RAM2](docs/ram2-tail.ru.md).
- [RAM2 и датчик: семь совпадающих половинных окон](docs/ram2-mirrored-half-window-bank.ru.md).
- [Основной процессор и датчик: четыре совпадающих набора БИХ](docs/ram2-mirrored-iir-resampler-presets.ru.md).

</details>

<details>
<summary>Диагностические строки и ссылки из кода</summary>


- [Дополнительные звуковые записи XIP](docs/xip-label-neighbors.ru.md).
- [Аудиометки XIP и их вызывающий код](docs/xip-label-dispatch.ru.md).
- [Аудио- и калибровочные записи XIP](docs/xip-label-middle.ru.md).
- [Аудиометки раннего участка XIP](docs/xip-label-earlier.ru.md).
- [Метки таймеров и аудио в XIP](docs/xip-timer-audio-labels.ru.md).
- [Аудиометки HAL кодека в XIP](docs/xip-codec-hal-labels.ru.md).
- [Метки медиапотоков в XIP](docs/xip-media-worker-labels.ru.md).
- [Метки потоков кодеков в XIP](docs/xip-codec-worker-labels.ru.md).
- [Метки голосового DSP и аудио в XIP](docs/xip-voice-dsp-labels.ru.md).
- [Метки запуска аудио](docs/xip-media-init-labels.ru.md).

</details>

OTA: **1 454 206 байт**, 19 потоков LZMA1. После распаковки: **2 377 308 байт**. Идентификатор изделия `0x066C12`, контрольная сумма контейнера `0x4E9CC64B`. [Хеши и пример распаковки](#file-metadata). [Статическая проверка](#reproduce-the-static-checks) читает файл и не запускает прошивку.

В бинарнике подтверждаются цель сборки `best1502p`, RTX5, отдельная прошивка `sensor_hub` и пять непустых оверлеев, в том числе Elevoc и четыре варианта декодирования A2DP. В таблице A2DP есть SBC, AAC и два профиля LHDC. Владелец сообщил, что LHDC lossless проверяли и он не заработал. [Проверка связности декодера](docs/lhdc-lossless.ru.md) показала, что флаг влияет на выделение буферов, но не выбирает отдельный декодер в проверенном тракте.

## Лицензия

Оригинальные скрипты анализа (`analysis/`) и документация (`docs/`, `README.md`) распространяются под лицензией GNU General Public License v3.0 или более поздней версии ([LICENSE](LICENSE)). Для частей, принадлежащих автору проекта, по запросу доступны альтернативные или коммерческие условия лицензирования — свяжитесь с [gimgiwer](https://github.com/gimgiwer). Бинарный образ OTA-прошивки (`realme Buds Air8 Pro&643&1.1.0.90.bin`) остаётся собственностью соответствующих правообладателей (realme / OPPO / Bestechnic).

[К английской версии](#english)
