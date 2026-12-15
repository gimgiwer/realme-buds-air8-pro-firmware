# Sensor-hub DSP: recovered entry points

English | [Русский](sensor-dsp.ru.md) · [Firmware map](firmware-map.md) · [Firmware analysis](firmware-analysis.md)

This pass examines audio processing in the `1.1.0.90` sensor image. “Runtime” addresses below are Thumb instruction-view addresses, not offsets in the OTA. Entry status means the target of an observed direct `BL` and a compatible prologue. A diagnostic-name cross-reference ties the code to a subsystem but does not recover the complete original symbol table, ABI, or C source.

The [event and wind pipeline follow-up](sensor-wind-event.md) adds two more named entries and follows the resampler, packed spectrum and wind history in detail.

The [adaptive FIR follow-up](sensor-fir.md) traces stage transitions and the guarded float-to-Q23 coefficient path.

See also: [Sensor transform tables](sensor-tables.md).

## Evidence

| Role supported by bytes | Entry | Unpacked file offset | Direct call site | Name cross-reference |
| --- | ---: | ---: | ---: | --- |
| FIR-LMS state creation | `0x004c2f80` | `0x1ea78c` | `0x0054a07c` | `movw/movt` at `0x004c2fb2/0x004c2fba` constructs `0x202e04a4` (`anc_ff_fir_lms_create`, file `0x1fa6d0`). |
| FIR-LMS processing | `0x004c4560` | `0x1ebd6c` | `0x004c0824` | `0x004c4770/0x004c477c` constructs `0x202e0525` (`anc_ff_fir_lms_process`, file `0x1fa751`). |
| Event detector processing | `0x004c9838` | `0x1f1044` | `0x004c067a` | `0x004c9946/0x004c9950` constructs `0x202e0960` (`event_detection_process`, file `0x1fab8c`). |
| Wind detector creation | `0x004cce98` | `0x1f46a4` | `0x004c8b1a` | PC-relative `adr` at `0x004cceac` reaches the string `wind_identify_create` at `0x004ccf7c` (file `0x1f4788`). |
| Wind detector processing | `0x004ccfe0` | `0x1f47ec` | `0x004c8ffe` | `addw r2, pc, #0x530` at `0x004cd4a0` reaches `0x004cd9d4` (`wind_identify`, file `0x1f51e0`). |
| Tonly mode selection | `0x00549e84` | `0x1d2d24` | `0x004c09aa` | Literal load at `0x00549f2e` reaches `0x20305130` (file `0x1e5c90`) before a diagnostic call. Previously cited `0x20302c90` lies in a trace-module string table and is not the routine. |
| CP FIR-LMS initialization wrapper | `0x0054a43c` | `0x1d32dc` | `0x00549fee` | Literal loads at `0x0054a4ba` and `0x0054a4ec` resolve `0x2030549c` (`fir_lms_cp_init`, file `0x1e5ffc`). |

## What the routines do

**FIR-LMS creation.** The higher-level routine starting at `0x00549fc4` passes `0x7d00` and `0xf0` in the first two argument registers at call site `0x0054a07c`. The callee checks the second argument against `0xf0` (240), then accepts first-argument values `0x3e80` (16,000) and `0x7d00` (32,000) at `0x004c3012..0x004c301c`. The alternate branch at `0x004c4248` checks `0xbb80` (48,000) and rejoins the same path on equality. This confirms three accepted values in this constructor and the 32,000/240 choice at one caller. It does not show all rates can be selected in the consumer UI. The routine requests a `0x97c`-byte allocation through an imported callback before the checks.

**FIR-LMS processing.** At entry, the fourth argument is checked against 2 with an unsigned comparison. Values below 2 take a zero-return path. The current context counter at `+0x3c` advances while the previous value is at most `0x45`; that path uses a separate return code rather than the main DSP path. The main path compares the third argument with the value at `ctx+0x2c`. Caller `0x004c0824` passes 240 in the third register. Other control bytes are copied into a per-context block at `+0x1a8`; flags and coefficient-update diagnostics vary with phase selectors including 2, 4 and 7. These are internal field observations, not public settings or a recovered C struct.

**Event detector.** The wrapper calls with 240 in the third argument, while the callee also uses a local value of 120. Those constants alone do not describe the transform. The [event/wind follow-up](sensor-wind-event.md) independently resolves the 32-to-16 kHz conversion, 120-sample hop and 256-point real-spectrum calculation with 129 bins at the observed caller. It identifies the repeated `0x004d2b44` helper as a callback adapter and `0x004cb61c` as a field getter rather than separate DSP kernels.

**Wind detector.** The create path sets up a small context and uses an indirect allocation callback. The processing path at `0x004ccfe0` loads several state pointers, multiplies and accumulates float values, then calculates and logs wind metrics. The state transition at `0x004cd600` is a seven-byte `TBB` table indexed by `state - 1`. The unsigned `CMP #6; BHI` guard sends out-of-range values to `0x004cd6f0`. The seven destinations are `0x004cd60c`, `0x004cd6f0`, `0x004cd63c`, `0x004cd6f0`, `0x004cd674`, `0x004cd6f0`, and `0x004cd6b0`. These entries are data, not Thumb instructions. The branch at caller `0x004c9002` checks a return value of 1 and sets output fields; it does not identify their wire or user-facing meaning.

## Reproduction and limits

The two instruction windows are sensor entry 0 (`0x00540000` at file `0x1c8ea0`) and entry 4 (`0x004c0000` at file `0x1e780c`). Resident string/data addresses come from the separate sensor load records. The verifier below reads only the known firmware image and checks the named evidence:

```sh
python3 analysis/verify_sensor_dsp.py unpacked.bin
```

REA 7.1.0 with headless Ghidra was used as a second view of selected functions, importing the segment-4 slice `[0x1e780c, 0x1fa36c)` at `0x004c0000` as ARMv8-M Thumb. Single-segment decompilation does not map the other sensor memory regions or peripherals, so the verified bytes and direct call/diagnostic references take precedence where cross-segment flow is incomplete. No target execution was needed.

The remaining work includes recovering structures and indirect callback tables, classifying reachable helpers, and checking whether the documented paths are active at runtime. The raw Thumb census should not be read as a count of fully reconstructed routines.
