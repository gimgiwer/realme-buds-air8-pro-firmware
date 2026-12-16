# Firmware map: realme Buds Air 8 Pro 1.1.0.90

English | [Русский](firmware-map.ru.md) · [Firmware analysis](firmware-analysis.md) · [README](../README.md)

## Coverage and reproducibility

This map covers every byte of the **2,377,308-byte unpacked OTA image**, including the embedded sensor firmware. That is complete *physical region coverage*, not an identification of every instruction or function. No flash readback, charging-case firmware, live execution, factory data, or separate bootloader image was used. The OTA begins with the application image at flash offset `0x18000`; the preceding flash sector range is outside this sample. File offsets below are offsets into `unpacked.bin`, not into the compressed OTA.

Run the unpacker in [README](../README.md) first. Then run:

```sh
python3 analysis/map_firmware.py unpacked.bin
python3 analysis/map_firmware.py unpacked.bin --thumb
```

The first command requires only Python 3.10+ and prints separately hashed, non-overlapping regions. The optional second command requires Capstone (results below were measured with 5.0.7). It walks direct Thumb branches and calls from typed roots, using different address views for the main MCU, sensor and each populated CP slot. It does not execute target code. It does not resolve indirect calls, untyped jump tables, synthesized interrupt registrations, or the complete C++ object graph. The exceptions are twelve bounded sensor tables, two [Main RAM2 formatter tables](ram2-map.md), thirteen Main XIP tables ([three earlier](xip-mixed.md), [six peripheral tables](xip-peripheral-dispatch.md), [three prompt tables](xip-label-dispatch.md) and [one voice mailbox table](voice-audio.md)), and one [CP slot-0 table](cp0-code.md). Consequently, its counts are neither a full function count nor proof of runtime reachability; wrong roots and data decoded as Thumb can still cause false positives. Unknown bytes were not declared code.

Additional entry points: [RTOS thread creation](rtos-threads.md), [CP audio dispatch](cp-audio.md), [sensor event/wind](sensor-wind-event.md), and [peripheral state machines](peripherals.md).

For any individual file offset, use the [byte evidence index](byte-evidence.md). Unlike the region map, it distinguishes data annotations, candidate Thumb instructions and unclassified bytes.

## Main image

- **Reset and exception initialization.** The header gives a reset veneer at unpacked `0x10`; the literal at `0x54` is the odd Thumb pointer `0x0c018015`. The two stack literals are `0x2015c000` and `0x20159f00`. The routine at XIP `0x0c019d44` fills **110 vector entries**: the first 16 are read from `0x0c01a058`; indices 16–109 receive `0x0c019d39`. VTOR is then set to `0x200b0000`. These are initialization defaults, not a census of live handlers.
- **CP reset and overlays.** The CP initialization code at `0x0c0b34f4` uses the same 16 + 94 pattern, with source `0x2c213f80`, default handler `0x0c0b33f1`, and destination `0x20010000`. Five overlay slots have payloads: **0** Elevoc, **1** SBC, **4** AAC, **6** LHDC/LLAC, **8** LHDC v5. Seven slots have four zero bytes in each of their text and data slots; slot 12 has null boundaries. The shared runtime windows cannot be treated as five concurrently mapped regions.
- **Data and alignment.** The 12 bytes at `0x042174..0x042180` are zero alignment between the two overlay banks. The 25,540-byte initialized data image maps to `0x200c8180`. The larger zero-initialized RAM range is not stored as that many bytes in the file. Binwalk located CRC32, SHA-256 and AES table signatures in the main image; constants alone do not identify their consumers or prove that any payload is encrypted or authenticated.
- **Subsystem boundary.** The main XIP window splits around an independently described sensor file. Thumb/IRQ code, codec control, runtime tables and data are mixed in the XIP ranges; neither of those ranges should be bulk labeled as instructions. See the [subsystem notes](firmware-analysis.md) for codec negotiation, ANC, microphones, Bluetooth and peripherals.

## Sensor hub directory

At unpacked `0x1c8e10` is a nested image of `0x33164` bytes. Its header values give a payload start at relative `0x90`, and the `.code_seg_map` descriptor leads to a relative `0x48..0x90` directory. The loader's **12-byte stride** at `0x0c0b36ce` matches six little-endian triples **(destination, image-relative source, size)**. The triples are not sorted by storage address. Their payload intervals cover relative `0x90..0x33160` exactly, followed by four trailing bytes.

| Entry | Relative source | Destination | Bytes | Direct evidence / interpretation |
| --- | ---: | ---: | ---: | --- |
| 0 | `0x000090` | `0x20340000` | 97,760 | Starts with `ldr r3, [pc, #0]; bx r3`; its literal `0x0054256d` leads to a Thumb entry writing MSP/MSPLIM. Instruction view begins at `0x00540000`. |
| 1 | `0x017e70` | `0x20357de0` | 32 | Short initialized segment adjacent to entry 0 in RAM; role not assigned. |
| 2 | `0x017e90` | `0x20300140` | 27,500 | Mixed strings/tables; includes the sensor's RTX banner. Remaining records not fully typed. |
| 3 | `0x0330e8` | `0x20306cac` | 120 | Sensor build strings, separate from the main build metadata. This destination also appears in the nested header. |
| 4 | `0x01e9fc` | `0x202c0000` | 76,640 | Starts with a Thumb prologue and includes DSP code; instruction view `0x004c0000` uses the same alias delta as entry 0. |
| 5 | `0x03155c` | `0x202e0140` | 7,052 | Diagnostic strings and data. In particular `0x1fa6d0`, `0x1fa751` and `0x1fab8c` locate text labels, not callable FIR-LMS or howling detector entry points. |

Other samples: `wind_identify` at unpacked `0x1f51e0` is also ASCII. The nearby `0x1f4774` bytes decode as Thumb instructions in entry 4, but the verified snippet begins inside a sequence, not at a proven function boundary. The sensor has a separate build timestamp and `RTX V5.5.1` string; these do not indicate that the same set of threads is instantiated on both cores.

## Physical inventory

All endpoints are half-open. The overlay text and data banks are summarized here; the generator prints each slot, including placeholders, separately.

| Offset range | Bytes | Region |
| --- | ---: | --- |
| `0x000000..0x000010` | 16 | Main boot header |
| `0x000010..0x0020b0` | 8,352 | Early XIP and exceptions |
| `0x0020b0..0x00b5a8` | 38,136 | Main SRAM 1 |
| `0x00b5a8..0x019b88` | 58,848 | Main SRAM 2 |
| `0x019b88..0x01d0c8` | 13,632 | Main upper SRAM |
| `0x01d0c8..0x01dc40` | 2,936 | CP resident |
| `0x01dc40..0x01dca8` | 104 | CP initialized data |
| `0x01dca8..0x042174` | 148,684 | CP overlay text bank |
| `0x042174..0x042180` | 12 | Overlay alignment |
| `0x042180..0x05bc6c` | 105,196 | CP overlay data bank |
| `0x05bc6c..0x1c8e10` | 1,495,460 | Main XIP before sensor |
| `0x1c8e10..0x1fbf74` | 209,252 | Embedded sensor image |
| `0x1fbf74..0x23e104` | 270,736 | Main XIP after sensor |
| `0x23e104..0x2444c8` | 25,540 | Main initialized data |
| `0x2444c8..0x24465c` | 404 | Main build metadata and tail |

## Thumb census

Seeds include reset, visible exception pointers, previously checked audio/DSP and driver entry points, and 14 checked callback pointers in each of the four audio decoder overlays. The sensor walk includes the [five capture callbacks, CP task 8 worker, and the typed capture-ID jump table](sensor-callbacks.md). These seeds and the table added 16,846 distinct visited bytes; visited does not mean manually analyzed. The MCU seed for [spatial audio](spatial-audio.md) uses the verified function entry, not the second halfword of a later instruction. The CP base view includes the verified [channel receive, completion and pending-work loop](cp-resident-audio.md) as roots. Each overlay has its own view. In [one proven CP0 tail](cp0-tail.md), the walk stops at checked non-returning calls instead of decoding the literal words that follow them. CP-local references outside a selected overlay are not followed through the shared window; this is one reason the smaller overlay counts are limited.

| Context | Roots | Roots + distinct direct call targets | Instructions visited | Distinct bytes visited |
| --- | ---: | ---: | ---: | ---: |
| Main MCU | 351 | 3718 | 210999 | 575964 |
| Sensor hub | 55 | 520 | 51079 | 150514 |
| CP base | 12 | 13 | 489 | 1204 |
| CP overlay 0 | 59 | 162 | 17195 | 52474 |
| CP overlay 1 | 15 | 35 | 1186 | 3048 |
| CP overlay 4 | 17 | 53 | 1521 | 3912 |
| CP overlay 6 | 15 | 100 | 16305 | 49374 |
| CP overlay 8 | 18 | 101 | 12002 | 33970 |

The biggest remaining gaps are indirect call and jump-table recovery, exact function boundaries inside the mixed main XIP regions, and the remainder of the sensor DSP call graph. The [DSP entry-point report](sensor-dsp.md) adds seven grounded entry points and one typed jump table. Runtime feature claims such as LHDC lossless, LE Audio and active ANC behavior still need separate device evidence.


## Analysis ledger

| Workstream | Verified so far | Next evidence to recover |
| --- | --- | --- |
| OTA and load map | All physical byte ranges, chunk checks and sensor segment bounds | Cross-image reuse and overlays across releases, only if another image is available |
| Main MCU | Boot, 26 named thread creation sites, [EQ](eq-coefficients.md), [key events](key-dispatch.md) and [HD/HC/ECD](hearing-and-ear-scan.md) | Remaining callback tables, XIP boundaries and driver call graph |
| Sensor hub | Load directory, DSP anchors, spectrum/wind analysis, [FIR coefficient path](sensor-fir.md) and [DSP callback graph](sensor-callbacks.md) | Remaining FIFO data structures and indirect targets |
| CP and codecs | Five slot layouts, four decoder [queue and operation tables](codec-operations.md), [gain/DRC](audio-gain.md) and [A2DP buffering](a2dp-latency-factor.md) | CP callback graph and actual partition of data versus code in remaining overlays |
| Bluetooth, UI behavior and hardware | [Multipoint audio focus](multipoint.md), [gesture settings](gesture-settings.md), [capacitive wear](capsensor.md), [battery](battery-reporting.md), [call audio](call-audio.md), and [call gestures](call-gestures.md); [Battery warning sounds](power-prompts.md); [Board power states](board-power.md); [Voice prompt queue](prompt-queue.md); [Wear and media controls](wear-behavior.md) | Live traces for which states and settings activate each branch; no runtime claim from a string alone |

### Reports by processor and topic

<details>
<summary>Main MCU</summary>

**Playback, A2DP and codec overlays**

- [A2DP: two 10-second timers with different roles](xip-a2dp-two-timer-state.md)
- [Audio startup: trigger countdown and exact masks](xip-audio-trigger-timer.md)
- [PCM: nominal half-buffer period and counter comparison](xip-stream-half-buffer-timing.md)
- [Playback synchronization guards and PID arithmetic](xip-playback-sync-records.md)
- [Audio analysis: why 1,000 skips the timer start](xip-audio-analysis-timer.md)
- [Playback synchronization: history and PID inputs](xip-playback-difference-history.md)
- [Playback and calls: local interval counters](xip-local-audio-interval-counters.md)
- [Playback clock differences: two calculations and their uses](xip-playback-clock-differences.md)
- [Fractional clock steps for playback and capture](xip-codec-fractional-step.md)
- [LLAC: the RAM2 power wrapper](ram2-cp6-power-wrapper.md)
- [RAM2: base-ten power arithmetic in CP6 and CP0](ram2-base10-power-core.md)

**EQ, gain and spatial audio**

- [Hearing compensation: gain limits and class selection](xip-hearing-compensation-gain-policy.md)
- [Hearing test tone synthesis and fades](xip-hearing-tone-renderer.md)
- [Ear scan spectrum and averaging](xip-ear-scan-spectrum.md)
- [Ear scan: smoothing and mixed signs](xip-ear-scan-spectrum-smoothing.md)
- [Ear scan: frequency, gain and Q limits](xip-ear-scan-local-eq-row-limits.md)
- [Ear scan: sorting and tied rows](xip-ear-scan-local-row-ordering.md)
- [Ear scan: which runs become candidates](xip-ear-scan-local-run-candidates.md)
- [Upper RAM: real FFT and mirror arithmetic](upper-ram-real-fft-forward-fold.md)
- [Hearing compensation in playback EQ](hearing-compensation-playback-eq.md)
- [Hearing compensation shelf coefficients](hearing-compensation-shelf-coefficients.md)
- [EQ coefficient installation](eq-installation.md)
- [Six-band EQ overlay and gain caps](xip-playback-six-band-overlay.md)
- [Playback EQ reference and header offset](xip-playback-eq-reference-preset.md)
- [Equalizer sine and cosine kernels](xip-f32-eq-trig-kernels.md)
- [Angle reduction in the binary32 EQ path](xip-f32-medium-angle-reduction.md)
- [Dynamic EQ type 8: all five coefficients](xip-type8-eq-coefficients.md)
- [EQ types 9 and 10: coefficient rounding](xip-type9-type10-eq-coefficients.md)
- [Dynamic EQ sample order and filter state](upper-ram-deq-output-biquad.md)
- [Dynamic EQ per-band levels and state](upper-ram-deq-band-analysis.md)
- [Dynamic EQ initial gains and envelope coefficients](xip-deq-setup-envelope-coefficients.md)
- [Playback dynamic EQ: buffer sizes and lifetime](xip-playback-deq-workspaces.md)
- [Dynamic EQ: analysis filters and shared history](xip-deq-analysis-band-constructor.md)
- [Dynamic EQ from a synthetic input to the filtered samples](deq-synthetic-numeric-chain.md)
- [Dynamic EQ to signed 16-bit and 24-bit PCM](deq-synthetic-pcm-output.md)
- [Audio data near the end of XIP](xip-audio-tail.md)
- [Dynamic EQ level and gain smoothing](xip-dynamic-eq-gain-update.md)
- [Dynamic EQ blend and release](ram2-playback-dynamic-eq-blend.md)
- [Dynamic EQ lane selection and duplication](ram2-playback-eq-lane-adapter.md)
- [Spatial PCM: delay lines and feedback](xip-spatial-delay-rings.md)
- [Spatial PCM: filtering before the delay lines](xip-spatial-delay-prefilter.md)
- [Spatial PCM: mixing paired delay lines](xip-spatial-delay-pair-mix.md)
- [Spatial PCM: which buffers reset on transitions](xip-spatial-transition-clears.md)
- [Spatial FIR: allocation and lifetime of the buffers](xip-spatial-fir-workspace-lifetime.md)
- [Spatial PCM: two blocks through the delay stage](xip-spatial-delay-block-replay.md)
- [Spatial PCM: scratch capacity and lane order](xip-spatial-delay-scratch-lifetime.md)
- [Stereo mixing and lane scales](xip-spatial-lane-transition.md)
- [Stereo fade and high-rate sample expansion](xip-spatial-transition-control.md)
- [PCM gain curves and timing](xip-pcm-gain-curves.md)
- [Decibels, linear gain and mute](xip-playback-db-linear-gain.md)
- [Capture, main and DAC2 gain conversion](xip-codec-gain-quantizers.md)
- [Playback level and envelope coefficients](xip-playback-level-envelope.md)
- [Software gain from the callback to PCM](xip-playback-software-gain-route.md)
- [PCM gain across separate sample lanes](xip-pointer-array-pcm-gain.md)
- [Playback: primary and auxiliary gain slots](xip-playback-gain-handle-lifecycle.md)
- [Logarithm and exponential in PCM gain](ram2-pcm-log-exp.md)
- [DAC routing and playback rate keys](xip-playback-dac-rate-paths.md)
- [DAC offset checks and playback gain](xip-playback-dc-compensation.md)
- [Analog gain steps and digital compensation](xip-analog-input-gain-balance.md)
- [Capture path masks and channel order](xip-input-path-config.md)
- [Local playback timing callbacks](xip-playback-clock-logic.md)
- [RAM2 local resampling arithmetic](ram2-resample-recurrence.md)
- [RAM2: four-lane decimation and rounding order](ram2-four-lane-decimator-replay.md)
- [Local PCM ring reader](xip-local-pcm-worker.md)
- [Local voice capture: admission and PCM cursor handling](xip-voice-pcm-capture-admission.md)
- [Local PCM ring: write, wrap and reset](upper-ram-voice-pcm-ring-append.md)
- [RAM2 sample repetition before filtering](ram2-rate-expansion.md)
- [Audio ring position from a RAM2 snapshot](ram2-audio-ring-position.md)
- [Local XIP audio arithmetic](xip-local-audio-math.md)
- [Upper RAM audio helpers](upper-ram-audio.md)
- [Spatial FIR: reversed taps and history across blocks](upper-ram-spatial-fir-block.md)
- [Spatial PCM: high-rate filtering and decimation](xip-spatial-high-rate-decimation.md)
- [RAM1 voice and timing routines](ram1-audio.md)
- [Boot clock request: voting and expiry](xip-boot-clock-request.md)
- [Initialized audio registry data](init-audio-state.md)
- [RAM2 terminal audio structures](ram2-final-audio.md)
- [Local XIP audio state and callbacks](xip-audio-state-islands.md)
- [Call playback EQ: 14 active and 26 unused slots](xip-call-playback-eq-template.md)
- [Initial sound and UI state](init-sound-state.md)

**Call audio, voice processing and CP0**

- [Local ring-tone timers and cancellation](xip-local-ringtone-timers.md)
- [mSBC and CVSD workspaces: setup and cleanup](xip-call-codec-workspaces.md)
- [Call PCM: paired 8 kHz sample-rate converters](xip-call-plc-resampler-pair.md)
- [Voice module lists and preset order](voice-module-registry.md)
- [Main voice PCM adapter](main-voice-pcm-adapter.md)
- [Call PCM channel order at the RAM1 handoff](ram1-voice-pcm-handoff.md)
- [Voice graph boundary keys](xip-voice-graph-interface.md)
- [Main MCU call PCM output](main-call-pcm-output.md)
- [Local call PCM gain processing](main-call-gain-processing.md)
- [Call playback readiness and PCM staging](main-call-playback-readiness.md)
- [Call DSP buffers and connections](xip-voice-route-buffers.md)
- [Voice callback order and final PCM conversion](xip-voice-process-order.md)
- [Voice workspace requests and layout](voice-workspace-sizing.md)
- [RAM1 voice DSP helpers](ram1-voice-dsp.md)
- [Beamformer: five stock parameters and their consumers](cp0-beamformer-stock-parameters.md)
- [Voice input gain and high-pass processing](xip-input-plugin-process.md)
- [Voice scene history and decisions](xip-voice-scene-analysis.md)
- [Voice sample format conversion](xip-voice-format-conversion.md)
- [Voice STFT input lanes](xip-voice-stft-analysis-module.md)
- [Voice echo cancellation: reference level and update decision](xip-lec-reference-update-gate.md)
- [Voice inverse transform and overlap](xip-stft-synthesis-lanes.md)
- [Crossfades between voice EQ profiles](xip-multi-eq-transitions.md)
- [Call compressor gain and smoothing](xip-call-drc-gain.md)
- [Voice capture and encoding](voice-audio.md)
- [Upper-RAM voice processing helpers](upper-ram-voice-init.md)
- [Voice DSP buffer reset](xip-voice-buffer-reset.md)
- [CP0 postfilter: stock gain inputs and band centers](cp0-postfilter-stock-gain-maps.md)
- [Voice workspace and overlapping STFT copies](ram1-voice-work-and-overlap-copy.md)

**Voice DSP: 18 compiled operators**

- [Mean-square operator and its constructor](xip-mean-square-operator.md)
- [MEAN across input buffers](xip-mean-operator.md)
- [ADD scaling and signed output](xip-add-operator.md)
- [CHUNK output layout](xip-chunk-operator.md)
- [CONCAT memory layouts](xip-concat-operator.md)
- [FEATNORM and per-row RMS](xip-feature-normalization.md)
- [DEPTH_CONV1 setup and numeric handoff](xip-depth-conv1-operator.md)
- [LAYER_NORM2 and row statistics](xip-layer-normalization.md)
- [FC input and output layout](xip-fc-operator.md)
- [LSTM setup and local state](xip-lstm-operator.md)
- [B_GRU setup and local state](xip-bgru-operator.md)
- [DSTCN_DSCNN setup and frame flow](xip-dstcn-dscnn-operator.md)
- [TCN setup and frame flow](xip-tcn-operator.md)

**ANC, wind, leakage and noise classification**

- [Eight ANC-assist modules: setup masks and frame rates](assist-registration.md)
- [ANC assist: rate checks and input groups](xip-assist-rate-dispatch.md)
- [ANC core startup and spectrum](xip-anc-assist-core.md)
- [ANC configuration: decoded fields and remaining gaps](assist-config-coverage.md)
- [Shared ANC setup fields and derived gates](xip-anc-assist-config-prefix.md)
- [Partial updates before the full configuration copy](xip-anc-assist-update-copy.md)
- [XIP local ANC and audio worker labels](xip-anc-worker-labels.md)
- [MCU noise and wind callbacks](main-anc-event-consumers.md)
- [Wind and KWS callbacks: masks and PCM](xip-wd-kws-local-callbacks.md)
- [PNC and custom leak calculations](xip-pnc-custom-leak-assist.md)
- [The FIR leak callback and its configuration flag](xip-fir-anc-leak-assist.md)
- [Noise configuration and result fields](xip-noise-assist-setup.md)
- [Noise thresholds, polling and weighted score](xip-noise-assist-score.md)
- [Wind and leakage parameter selection](xip-anc-assist-leak-wd-config.md)
- [Pilot callback, sample count and rate](xip-pilot-reference-callback.md)
- [Pilot delay and trend thresholds](xip-anc-assist-pilot-config.md)
- [Wind module: target and per-step update](xip-wd-guarded-state-step.md)
- [Pilot phase and quarter-wave lookup](xip-pilot-quarter-wave.md)
- [Pilot interpolation and filter history](xip-anc-assist-interpolation.md)
- [Five input planes and two high-pass sections](xip-fir-assist-front-end.md)
- [ANC-assist FIR banks and rate selectors](xip-dsp-coefficient-banks.md)
- [ANC-assist FIR processing and history](xip-assist-fir-processing.md)
- [FIR interpolation phases and history](xip-assist-fir-interpolation.md)
- [ANC gain table and local lookup](xip-anc-local-gain-lookup.md)
- [ANC biquad banks and identity sections](xip-anc-iir-bank-preparation.md)
- [ANC mode records and presence masks](xip-anc-mode-records.md)
- [ANC gain banks and a 512-step ramp](xip-anc-gain-banks.md)
- [ANC fade-out and whole-slot changes](xip-anc-fade-and-slot-reset.md)
- [ANC mailbox: five internal dispatch cases](xip-anc-mailbox-dispatch.md)
- [ANC: which row changes use both ramps?](xip-anc-mode-transition-matrix.md)
- [ANC capture: local setup and result handler](xip-anc-local-capture-setup.md)
- [MCPP audio setup: five application mutex slots](xip-mcpp-audio-synchronization.md)

**Touch, wear, battery and case**

- [Case, dock and wear: local event debounce](xip-bud-debounce-timer.md)
- [Capacitive gesture timing and candidate selection](capsensor-gesture-timing.md)
- [Wear detection: reference updates and moving averages](capsensor-wear-working-differences.md)
- [Wear detection: short and long medians](capsensor-wear-median-stability.md)
- [Wear candidates and their separate persistence counters](capsensor-wear-persistence.md)
- [Wear thresholds, retry and callback delivery](capsensor-wear-threshold-handoff.md)
- [Capacitive snapshot: sorted fields and readiness](capsensor-sample-snapshot.md)
- [Wear detection: two history stability tests](capsensor-wear-history-stability.md)
- [Key debounce: stable states and resets](xip-key-debounce-state.md)
- [Battery level: three independent qualification counters](xip-battery-local-qualification.md)
- [Case input: sampling and event suppression](xip-case-sample-latch-join.md)
- [Wear controls: three separate time intervals](xip-wear-media-timing.md)
- [ANC and audio startup data](init-peripherals.md)
- [Peripheral initializer records](init-peripheral-tail.md)
- [Audio and peripheral initialization records](init-audio-peripheral-state.md)
- [Local UI and audio initializers](init-ui-audio-defaults.md)
- [Capsensor state initializers](capsensor-state-init.md)
- [Local audio control initializers](init-local-audio-controls.md)
- [Capsensor baseline and state tracking](capsensor-baseline-math.md)
- [Peripheral sample and state transitions](peripheral-sampling-state.md)
- [NTC histories: raw samples and temperature classification](xip-ntc-sample-window.md)
- [Local battery level state](battery-level-state.md)
- [Battery level: accumulator and integer steps](xip-battery-gauge-accumulator.md)
- [Battery samples: five-slot average and coarse level](xip-battery-sample-window.md)
- [Battery sampling: one timer and two requested periods](xip-battery-sample-cadence.md)
- [Battery plug events: qualification and timer restarts](xip-battery-plug-debounce.md)
- [Local case or wear state transition](case-and-wear-transition.md)
- [Shared application timer queue](xip-app-timer-queue.md)
- [Capsensor calibration arithmetic](capsensor-calibration-arithmetic.md)
- [Capsensor calibration code adjustment](xip-capsensor-adjustment.md)

**Voice prompts and local audio controls**

- [Playback timing flag and prompt protection timer](xip-playback-timer-records.md)
- [Voice prompt source records](xip-prompt-source-records.md)
- [Local prompt playback configuration](xip-prompt-playback-config.md)
- [Prompt playback rate from a saved 12-byte record](xip-prompt-rate-config.md)
- [Prompt stream: start, fade and stop](xip-prompt-stream-lifecycle.md)
- [PCM fade completion: three qualifying passes](xip-aux-pcm-fade-completion.md)
- [Local prompt sample worker](xip-prompt-sample-worker.md)
- [Local prompt gain targets](xip-prompt-playback-fade.md)
- [Local audio and control labels](xip-audio-ui-labels.md)

**Memory regions and code layout**

- [RTX timer callbacks: deadlines, queue slots and execution](rtx-timer-callback-queue.md)
- [RTX: 21 thread records and their stack reservations](rtx-thread-descriptor-index.md)
- [AudioFlinger objects and operation names](xip-audioflinger-records.md)
- [Runtime event dispatch](runtime-dispatch.md)
- [MCU initialized data](init-data-map.md)
- [Main RAM2 code and tables](ram2-map.md)
- [RAM2 angle reduction for sine and cosine](ram2-f64-medium-angle-reduction.md)
- [RAM2 sine and cosine polynomial kernels](ram2-f64-trig-kernels.md)
- [Main XIP data tables](xip-tables.md)
- [Codec clock and gain tables](xip-layout.md)
- [Main XIP dispatch evidence](xip-mixed.md)
- [Opus tables after the sensor image](xip-post-sensor.md)
- [Peripheral dispatch in XIP](xip-peripheral-dispatch.md)
- [Peripheral data in XIP](xip-peripheral-data.md)
- [RAM2 library helpers](ram2-utilities.md)
- [RAM1 nominal utility entries](ram1-utilities.md)
- [XIP peripheral literals](xip-peripheral-literals.md)
- [RAM2 tail utility routines](ram2-tail.md)
- [RAM2 and sensor: seven matching half-windows](ram2-mirrored-half-window-bank.md)
- [Main and sensor: four matching IIR presets](ram2-mirrored-iir-resampler-presets.md)

**Diagnostic strings and cross-references**

- [Additional XIP audio records](xip-label-neighbors.md)
- [XIP audio labels and callers](xip-label-dispatch.md)
- [XIP calibration and audio records](xip-label-middle.md)
- [Earlier Main XIP audio labels](xip-label-earlier.md)
- [XIP timer and audio labels](xip-timer-audio-labels.md)
- [XIP codec HAL audio labels](xip-codec-hal-labels.md)
- [XIP media worker labels](xip-media-worker-labels.md)
- [XIP codec worker labels](xip-codec-worker-labels.md)
- [XIP voice DSP and audio labels](xip-voice-dsp-labels.md)
- [Media startup labels](xip-media-init-labels.md)

</details>

<details>
<summary>Sensor hub</summary>

**Call audio, voice processing and CP0**

- [Sensor echo cancellation](sensor-aec.md)
- [Sensor echo cancellation: spectral prediction](sensor-aec-spectral-synthesis.md)
- [Sensor echo cancellation: when the weights change](sensor-aec-weight-update-order.md)

**ANC, wind, leakage and noise classification**

- [Sensor DSP frames and results](sensor-frame-processing.md)
- [Sensor results reaching the MCU](sensor-results.md)
- [Sensor DSP dispatch tables](sensor4-modes.md)
- [Sensor hub ANC constants](sensor4-anc-constants.md)
- [Noise, wind and howling status tables](sensor-event-state-labels.md)
- [Wind status during a pending transition](sensor-wind-pending-transitions.md)
- [Sensor wind metric smoothing](sensor-wind-metric-smoothing.md)
- [Tone peaks and the four howling tests](sensor-tone-peak-classification.md)
- [Noise thresholds and transition counters](sensor-noise-transitions.md)
- [Leakage detection by power ratio](sensor-leak-power-ratio.md)
- [Near-speech detector and ANC gate](sensor-near-speech-metric.md)

**Sensor DSP, FIR and spectrum analysis**

- [Sensor FIR: which taps the quantizer reads](sensor-fir-tap-layout-and-raw-quantization.md)
- [Sensor FIR: power-ratio calculation](sensor-fir-power-ratio-report.md)
- [Tonly score: exact boundaries between four references](sensor-tonly-nearest-reference.md)
- [Tonly score: complex division and logarithmic averaging](sensor-tonly-ratio-aggregation.md)
- [Sensor transform tables](sensor-tables.md)
- [Sensor library dispatch](sensor0-code.md)
- [Sensor segment 2 data](sensor2-data.md)
- [Sensor runtime callbacks](sensor0-runtime.md)
- [Sensor PCM: three stream wrappers and sample counts](sensor-stream-pcm-contract.md)
- [Sensor segment 5 data](sensor5-data.md)
- [Small sensor-hub records](sensor-small-records.md)
- [Sensor hub DSP tables and consumers](sensor2-dsp-tables.md)
- [Sensor hub numeric helpers](sensor0-numeric-math.md)
- [Base-10 approximations for gain and noise levels](sensor-base10-approximations.md)
- [Sensor PCM decimator arithmetic](sensor-decimator-math.md)
- [Sensor sample expansion and filter order](sensor-rate-expansion.md)
- [Sensor resampler frequency response](sensor-resampler-response.md)
- [Sensor biquad fallback at half the sample rate](sensor-biquad-nyquist-fallback.md)
- [Sensor filter parameter bounds](sensor-filter-parameter-bounds.md)
- [Sensor FIR quantization and state](sensor-fir-quantization.md)
- [Sensor FIR: full convolution and retained prefix](sensor-fir-coefficient-convolution.md)
- [Sensor FIR signal staging](sensor-fir-signal-path.md)
- [Sensor FIR: training accumulators and sample history](sensor-training-fir-accumulation.md)
- [Sensor spectral state update](sensor-spectral-state-update.md)
- [Sensor spectral convergence metric](sensor-spectral-metric-readout.md)
- [Sensor DSP timing and report counters](sensor-dsp-reporting.md)
- [Sensor FIR: one timing sample per invocation](sensor-fir-stream-profiler.md)
- [Sensor biquad type selection and gain](sensor-biquad-design.md)
- [Sensor biquads: band-pass, notch and all-pass responses](sensor-biquad-band-notch-allpass.md)
- [Sensor biquads: peak and shelf responses](sensor-biquad-peak-and-shelves.md)
- [Optional gain in the sensor echo canceller](sensor-aec-optional-gain.md)
- [Recovering filter taps from the sensor echo canceller](sensor-aec-tap-extraction.md)
- [Echo cancellation: weights for filter partitions](sensor-aec-partition-weights.md)
- [Sensor echo cancellation: updating partition weights](sensor-aec-adaptive-partition-scales.md)
- [Sensor real FFT input and output layouts](sensor-real-fft-forward-layout.md)
- [Sensor real FFT: paired interior bins](sensor-real-fft-interior-pairs.md)
- [Sensor FFT ordered swaps and digit reversal](sensor-fft-permutation.md)
- [Sensor complex FFT: the first split and the 64-point worker](sensor-complex-fft-radix-entry.md)
- [Sensor radix-8 arithmetic and fused products](sensor-complex-fft-radix8-butterfly.md)
- [Sensor complex FFT: complete transform checks](sensor-complex-fft-composition.md)
- [FIR stage counters and coefficient updates](sensor-fir-stage-config.md)
- [Sensor FIR: calibration gain and repeated target updates](sensor-fir-calibrated-gain-replay.md)
- [Sensor FIR: 320 reversed taps and quantization](sensor-fir-generated-bank-q15.md)
- [FIR controller snapshots and diagnostic cadence](sensor-fir-controller-snapshot.md)
- [Sensor event and echo filter workspaces](sensor-event-aec-workspaces.md)
- [Sensor echo cancellation: input scales and output rounding](sensor-aec-capture-numeric-contract.md)
- [Sensor event FFT plan and generated twiddles](sensor-event-fft-plan.md)
- [Sensor FFT: the even-length boundary in radix 4](sensor-event-radix4-even-span.md)
- [Sensor window power and reference level](sensor-event-window-power.md)
- [Sensor window energy by hop phase](sensor-window-overlap-energy.md)

</details>

<details>
<summary>CP and codecs</summary>

**Playback, A2DP and codec overlays**

- [Playback clock correction](playback-clock.md)
- [A2DP stream lifecycle](stream-lifecycle.md)
- [Decoder PCM handoff](codec-pcm.md)
- [Resident CP audio dispatch](cp-resident-audio.md)
- [Codec data tables](codec-data-map.md)
- [Resident CP audio literals and initialization](cp-resident-data.md)
- [SBC and AAC overlay data](sbc-aac-data.md)
- [SBC and AAC nominal audio helpers](sbc-aac-kernels.md)
- [SBC PCM work record and output prefix](sbc-pcm-work-record.md)
- [AAC local PCM staging](aac-pcm-local-staging.md)
- [AAC PCM: two views of the output byte count](aac-pcm-info-bridge.md)
- [LLAC synthesis window data](cp6-coefficients.md)
- [LLAC DSP code boundaries](cp6-dsp-code.md)
- [LLAC eight-pair transform and rounding](cp6-radix8-butterfly.md)
- [LLAC 15-pair stage: outputs 0, 5 and 10](cp6-radix15-third-harmonics.md)
- [LLAC 15-pair stage: outputs 3, 6, 9 and 12](cp6-radix15-fifth-harmonics.md)
- [LLAC 15-pair stage: last eight outputs and full check](cp6-radix15-mixed-outputs.md)
- [LLAC: full 120-pair transform and output order](cp6-r120-joined-transform.md)
- [LLAC rotations around the 120-pair transform](cp6-r120-rotation-wrapper.md)
- [LLAC ten-pair arithmetic for the 110-pair transform](cp6-radix10-butterfly.md)
- [LLAC eleven-pair arithmetic and accumulation order](cp6-radix11-butterfly.md)
- [LLAC 110-point transform and output order](cp6-r110-joined-transform.md)
- [LLAC rotations and orthonormal type-IV cosine transform](cp6-generated-rotation-replay.md)
- [LLAC overlap order with synthetic weights](cp6-window-history-composition.md)
- [LLAC: two output planes and final sample packing](cp6-llac-pcm-output-replay.md)
- [LLAC numeric table consumers](cp6-numeric-tables.md)
- [LLAC synthesis state and scalars](cp6-synthesis-state.md)
- [LLAC post-transform arithmetic](cp6-post-transform-math.md)
- [LLAC: spectral neighborhoods and delayed writes](cp6-spectral-neighborhood-fill.md)
- [LLAC: spectral fill and subsequent gain](cp6-spectral-fill-gain-join.md)
- [LLAC spectral scaling routines](cp6-spectral-scale-reconstruction.md)
- [LLAC local sample staging](cp6-local-sample-staging.md)
- [CP6 envelope exponent interpolation](cp6-envelope-exponent-interpolation.md)
- [LLAC envelope: signed sine coefficients and fused sums](cp6-envelope-trig-basis.md)
- [LLAC: 16 envelope knots and the inverse cosine transform](cp6-envelope-knot-cosine-composition.md)
- [LLAC: from envelope knots to linear gain](cp6-envelope-knot-to-linear-gain.md)
- [LHDC v5 nominal DSP data](cp8-data-map.md)
- [LHDC v5 nominal DSP kernels](cp8-dsp-code.md)
- [LHDC v5 twiddle generation and rounding](cp8-generated-twiddles.md)
- [LHDC v5 fixed-point data and operations](cp8-fixed-point-detail.md)
- [LHDC v5: conditioned exponential gain](cp8-conditioned-exponential-gain.md)
- [LHDC v5: adaptive group steps before smoothing](cp8-group-step-recurrence.md)
- [LHDC v5 local output conversion](cp8-local-audio-math.md)
- [LHDC v5 spectral gap filling](cp8-spectral-zero-run-fill.md)
- [LHDC v5: Q20 spectral products and remaining samples](cp8-spectral-q20-products.md)
- [CP8 synthesis window coefficients](cp8-window-coefficient-quantization.md)
- [LHDC v5 synthesis rotations and scratch reuse](cp8-synthesis-rotations.md)
- [LHDC v5 overlap reconstruction](cp8-overlap-reconstruction.md)
- [LHDC v5 alternate local overlap path](cp8-synthesis-overlap-alternative.md)
- [LHDC v5 five-way input scaling and rounding](cp8-radix5-input-normalization.md)
- [LHDC v5 symmetric radix-5 outputs](cp8-radix5-symmetric-outputs.md)
- [LHDC v5 three-way combination and signed shifts](cp8-radix3-combination.md)
- [LHDC v5 final radix-4 stages](cp8-radix4-final-combination.md)
- [LHDC v5 comparison with a direct 240-point transform](cp8-r240-numeric-check.md)
- [LHDC v5 transform with reconstructed coefficients](cp8-r240-twiddle-replay.md)
- [LHDC v5 three-way merges at lengths 120 and 480](cp8-three-way-merges.md)
- [LHDC v5 two-way merge at lengths 120 and 480](cp8-radix2-combination.md)
- [LHDC v5 four-way merges at lengths 120 and 480](cp8-outer-radix4-merges.md)
- [LHDC v5: complete checks for all three transform sizes](cp8-joined-transforms.md)
- [LHDC v5 transform setup: stored factors and lengths](cp8-transform-factor-cursors.md)
- [LHDC v5 synthesis and the type-IV cosine transform](cp8-real-synthesis-dct.md)
- [LHDC v5 two-block inverse transform and overlap](cp8-imdct-overlap.md)
- [LHDC v5: quantized output and raw overlap history](cp8-quantized-overlap-replay.md)
- [LHDC v5: output representation and lane order](cp8-pcm-output-layout.md)
- [LHDC v5: following quantized words into PCM lanes](cp8-quantized-pcm-lane-join.md)
- [LHDC v5: separate lane histories for overlap](cp8-overlap-lane-history.md)
- [LHDC v5: preparation of the PCM staging buffer](cp8-pcm-staging-prefill.md)

**EQ, gain and spatial audio**

- [Spatial PCM processing](spatial-audio.md)
- [Quiet PCM consumers](quiet-routing.md)

**Call audio, voice processing and CP0**

- [CP0 beamformer and noise-suppression routes](cp0-voice-route-rows.md)
- [CP0 beamformer phase vector](cp0-beamformer-phase-vector.md)
- [CP0 beamformer complex weights and output](cp0-beamformer-complex-output.md)
- [CP0 beamformer output replacement and suffixes](cp0-beamformer-output-routing.md)
- [CP0 alternate spectrum: power tracking and selection](cp0-beamformer-alternate-selection.md)
- [CP0 beamformer: 32 nonzero control weights](cp0-beamformer-control-taper.md)
- [CP0 voice frame handoff and worker order](cp0-voice-frame-dispatch.md)
- [CP0 voice: input tags, frame length and transform size](cp0-voice-init-geometry.md)
- [CP0 voice modules: objects and callback binding](cp0-voice-module-construction.md)
- [CP0 postfilter: 16 workspace requests](cp0-postfilter-workspace-layout.md)
- [Voice: two uses of the same block exponent](cp0-voice-block-exponent-join.md)
- [CP0 reference spectra and residual selection](cp0-cross-spectrum-cancellation.md)
- [CP0 echo cancellation: reusing the previous estimates](cp0-lec-two-frame-cancellation.md)
- [CP slot 0 module code](cp0-code.md)
- [CP0 layer scheduling and history moves](cp0-layer-run-state.md)
- [CP model data boundaries](cp-model-map.md)
- [CP slot 0 library boundaries](cp0-tail.md)
- [Resident codec-overlay audio utilities](cp0-audio-utilities.md)
- [CP0 FFT construction, packing and scaling](cp0-audio-transform.md)
- [CP0 real FFT: mirrored bins and endpoints](cp0-real-fft-mirror-fold.md)
- [CP0 FFT: reordering complex pairs](cp0-fft-pair-permutation.md)
- [CP0 FFT: first complex radix-4 stage](cp0-fft-first-radix4-stage.md)
- [CP0 FFT: strided stages and fused rotations](cp0-fft-strided-radix4-stage.md)
- [CP0 FFT: complete forward and inverse host replay](cp0-real-fft-forward-inverse.md)
- [CP0 FFT: coefficients from the firmware arithmetic](cp0-fft-stock-coefficient-generation.md)
- [CP0 voice: two-hop spectral loopback](cp0-voice-stft-two-hop-replay.md)
- [CP0 voice DSP math](cp0-voice-nominal-math.md)
- [CP0 four-band RMS and held ratios](cp0-ratio-smoothing.md)
- [CP0 voice setup: conversion of gain and power factors](cp0-voice-setup-scalar-maps.md)
- [CP0 postfilter: reference magnitudes and band inputs](cp0-postfilter-reference-band-input.md)
- [CP0 postfilter: reusing the reference buffer for power](cp0-postfilter-fused-power-workspace.md)
- [CP0 gain interpolation across bins](cp0-band-gain-interpolation.md)
- [CP0 local PCM reconstruction](cp0-local-audio-math.md)
- [CP0 voice filter literals](cp0-voice-filter-literals.md)
- [CP0 voice spectral kernels](cp0-voice-bin-kernels.md)
- [CP0 voice fusion: two history ratios and one phase control](cp0-voice-fusion-history-control.md)
- [CP0 postfilter: smoothing 40 spectral groups](cp0-postfilter-run-smoothing.md)
- [CP0 postfilter: gain curves for two spectral groups](cp0-postfilter-run-gain-curves.md)
- [CP0 complex audio post-filter](cp0-complex-audio-gain.md)
- [CP0 scalar output and optional complex phase](cp0-complex-phase-restoration.md)
- [CP0 logarithmic magnitudes and source order](cp0-voice-log-magnitude.md)
- [CP0 local voice statistics](cp0-voice-statistic-update.md)
- [CP0 startup averaging and rounding](cp0-anf-startup-average.md)
- [CP0 adaptation of two level estimates](cp0-anf-dual-level-adaptation.md)
- [CP0 threshold between two level comparisons](cp0-anf-level-comparison.md)
- [CP0 consecutive decisions and level resets](cp0-anf-decision-streaks.md)
- [CP0 local voice analysis arithmetic](cp0-voice-analysis-arithmetic.md)
- [CP0 spectral means and residual restore](cp0-local-spectral-reduction.md)
- [CP0 spectral statistics and reset gate](cp0-spectral-normalization.md)
- [CP0 signed-16 sigmoid and tanh arithmetic](cp0-quantized-activation.md)
- [CP0 PReLU groups and signed quantization](cp0-prelu-quantization.md)
- [CP0 QCVT scaling and conversion](cp0-qcvt-conversion.md)
- [CP0 activation calls and return values](cp0-activation-dispatch.md)

**Voice DSP: 18 compiled operators**

- [CONV1 and the shared DCNN1_X constructor](cp0-conv1-operator.md)
- [GRU gate and state sequence](cp0-gru-operator.md)
- [RESHAPE and VMUL in slot 0](cp0-reshape-vmul.md)

</details>
