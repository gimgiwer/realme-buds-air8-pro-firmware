# Sensor hub: capture callbacks and adaptive ANC routing

English | [Русский](sensor-callbacks.ru.md) · [DSP entries](sensor-dsp.md) · [Event and wind analysis](sensor-wind-event.md) · [FIR stages](sensor-fir.md)

In **1.1.0.90** the FIR-LMS capture path splits five input lanes into **240-sample blocks**. Depending on an internal selector, the producer or a coprocessor (CP) callback runs the event detector. Both routes converge on the same FIR wrapper. The feature used to choose an ANC mode comes from a **separate 512-point spectral calculation**, not the event detector's 256-point window.

All instruction addresses are in the sensor Thumb view with bit 0 cleared. File offsets refer to the unpacked image. Names in backticks follow the diagnostics, including spelling errors. The evidence is static: callback registration is not a trace of a live session.

See also: [Sensor DSP frames and results](sensor-frame-processing.md).

See also: [Sensor echo cancellation](sensor-aec.md).

See also: [Sensor results reaching the MCU](sensor-results.md).

See also: [Tonly score: exact boundaries between four references](sensor-tonly-nearest-reference.md).

## Capture dispatch

At `0x00547d6e` the capture service calls `load_capture_algo_process` (`0x00549188`) and stores the result at capture-context offset `+0x13c`. Its five-entry branch table at `0x0054919c` selects `0x005491aa` for **user ID 2**. That branch returns `0x2030484c` (file `0x1e53ac`), a table of five odd Thumb pointers. The destination labels all begin with `algo_process_voice_assist_fir_lms_`.

| Slot | Suffix | Indirect call | Target | Target file offset |
| ---: | --- | ---: | ---: | ---: |
| `+0` | `open` | `0x00547d90` | `0x00548c54` | `0x1d1af4` |
| `+4` | `close` | `0x00548478` | `0x00548c2c` | `0x1d1acc` |
| `+8` | `set_cfg` | `0x0054878e` | `0x00548d04` | `0x1d1ba4` |
| `+12` | `ctl` | `0x005488a6` | `0x00548c00` | `0x1d1aa0` |
| `+16` | `process` | `0x005485a0` | `0x00548b28` | `0x1d19c8` |

**Configuration and control differ.** For a non-null input, `set_cfg` simply returns zero. The `ctl` callback calls `voice_assist_fir_lms_set_cfg` at `0x0054a1d0`. Its jump table at `0x0054a1e8` uses control number minus two. Control 2 writes a mode byte to `B+0x24`, where `B = 0x20306a18`. Controls 6 and 7 copy three words to `B+0x2c` or one to `B+0x3c` and set bit 6 or 7 in the [pending mask](sensor-fir.md). These are internal control numbers, not phone commands.

**The diagnostic says 120, but the divisor is 240.** At `0x00548b30..0x00548b58` the code calculates `q = (uint64(n) × 0x88888889) >> 39`, then tests `n − 240q`. A nonzero remainder leads to the message containing `120 data_len`. Zero length skips processing. For each complete block the loop at `0x00548b84..0x00548bda` groups five pointers as **1 + 1 + 1 + 2**, stores length 240, calls `0x0054a2b8` and advances each lane by 960 bytes. Lane numbers below describe pointer order, not physical microphones.

## Three different allocation tables

The open callback calls `0x00549fc4` at `0x00548c8a`. This setup creates the acoustic echo cancellation (AEC), event and FIR contexts. Each constructor receives a three-function allocation interface. The first function takes a byte count and returns cleared storage; the second multiplies two sizes and clears that many bytes. The third is invoked during teardown.

| Context | Table / file | Bytes | Count × size | Release | Backing address / size |
| --- | --- | ---: | ---: | ---: | --- |
| Event and wind | `0x203069e8 / 0x1e7548` | `0x00549810` | `0x005497f0` | `0x005497a0` | `0x202e1d70 / 0x8400` |
| AEC | `0x20306a00 / 0x1e7560` | `0x00549984` | `0x00549964` | `0x00549914` | `0x20313368 / 0x7000` |
| FIR | `0x20306a5c / 0x1e75bc` | `0x00549ddc` | `0x00549c88` | `0x00549c84` | `0x20360000 / 0x26000` |

- At `0x0054a05a`, the event constructor receives its table in register r3. At `0x004c87fe` it requests 1 × 252 bytes and stores the table in the first word of the context. The same table reaches the wind constructor in r1 at `0x004c8b1a`. Its 1 × 176-byte request at `0x004ccec2` therefore uses the same heap. Wind teardown at `0x004ccf94` releases six arrays and the context via slot 2.
- `0x00549a50` returns the AEC table. At `0x0054a03a` it is the third argument to `anc_fir_lms_aec_init` (`0x0054a8c0`), which requests 24 bytes and three frame buffers of 960 bytes each, in addition to the inner processor. Both AEC and event release callbacks forward to `0x00546ae8` with different heap handles.
- At `0x0054a07c` r3 points to the FIR table. The indirect call at `0x004c2fce` requests `0x97c` bytes. The allocator advances the used count at `0x2031b7a0` in four-byte units of alignment. Its release function is just `BX lr`. The open path resets the used count; individual release calls do not reclaim space in this arena.

## How a frame reaches CP task 8

1. **Register.** `fir_lms_cp_init` calls `cp_accel_open` at `0x0054a450` with task 8 and descriptor `0x203054ac` (file `0x1e600c`). The five stored words are `[0, 0x004c09f5, 0, 0, 0]`. On registration, `0x0054f6ce..0x0054f6dc` copies the last four words into the corresponding slots of a 20-byte record at `0x20322b98 + 20 × task`. The first callback address is therefore `0x004c09f4` (file `0x1e8200`). No direct call to that worker is required.
2. **Notify.** The producer at `0x0054a684` passes `0x80` to `0x0054f844`. The receiver at `0x004c0a90` splits this into task 8 and event 0. It sets the flag at `0x202f2e1c + 7 + 2 × task + event`. The optional immediate callback at record offset +8 is null for this task.
3. **Dispatch.** `accel_main` calls the loop at `0x004c0be4`. It snapshots and clears 18 pending bytes, then walks nine records with two event positions each. Only a set flag and non-null pointer at +4 reach the indirect call at `0x004c0cc2`. This is a flag, not a count of pending audio frames.
4. **Consume.** The worker makes **three attempts per invocation**, not necessarily three successful reads. It tests a state byte at `0x2031bc86`, then checks the FIR queue first and the event queue if needed. The test at `0x00549ac8` uses the control ring: at least 20 readable bytes. A separate routing byte determines where event detection runs.
5. **Close.** At `0x0054a610`, `fir_lms_cp_deinit` calls `cp_accel_close` for task 8. Calls at `0x0054a61e/0x0054a62c` then attempt reads from both queues. The teardown clears routing and processing state bytes.

### Queues and lane order

| Queue | Descriptor | Audio storage | Control storage |
| --- | ---: | ---: | ---: |
| `fir_lms_fifo` | `0x202ede48` | `0x202edec0` | `0x202f1ac0` |
| `event_detection_fifo` | `0x202ea170` | `0x202ea1e8` | `0x202edde8` |

`0x00549a58` initializes five 3,072-byte audio rings per queue and one 96-byte control ring. Ring fields at offsets 0, 4, 8 and 12 are the buffer address, capacity, cumulative write count and cumulative read count. The two helpers at `0x00549674/0x005496c8` use the remainder modulo capacity to split a copy at the wrap point. The outer write and read helpers at `0x00549adc/0x00549b94` request 960 bytes per audio lane and 20 bytes of control data at this caller. The nominal sizes fit three complete audio blocks per lane and four complete control records. They are not a measured latency.

The diagnostic `flr_lms_cp_switch_event_detection_core` at `0x0054a318` identifies the writer of routing byte `0x2031bc84`. With a stable selector and queued data:

| Byte | Producer | CP worker |
| ---: | --- | --- |
| 0 | Calls the event wrapper at `0x0054a6b0`, then queues data to the FIR FIFO. | Reads the FIR FIFO at `0x004c0a32`. |
| 1 | Queues data to the event FIFO at `0x0054a6fe`. | With no FIR block ready, reads the event FIFO at `0x004c0a5e`, calls the event wrapper at `0x004c0a66` and rejoins the FIR path. Already queued FIR blocks have priority. |

The event wrapper `0x004c0654` requires a non-null context and stage **above 1**. It passes the five-lane descriptor to the detector, which uses the first three groups. The fifth argument points to the 20-byte control area. A separate event result can be copied as 52 bytes into a 268-byte internal envelope at `0x004c0696..0x004c06ca`. Neither size is a Bluetooth packet length.

In both routes the CP worker calls the FIR wrapper at `0x004c0a3e`. At `0x004c07e2..0x004c0824` the three FIR inputs are **lane 0, lane 1, lane 4 minus lane 3**, in that order. Lane 2 is not one of those three inputs.

## Why the same mode byte changes two things

The helper `0x0054a8ac` reads the last word of a 28-byte record at `0x203054c0 + 28 × mode` (table file `0x1e6020`). The 14 consecutive records before the next string yield these classes. This describes the visible data, not a validated list of app modes.

```text
mode    0  1  2  3  4  5  6  7  8  9 10 11 12 13
class   0  2  1  1  1  1  1  1  3  3  1  3  3  1
```

- **Class 2** takes the AEC branch at `0x0054a2d4`. The call at `0x0054a300` supplies lanes 1 and 3, with lane 1 also the destination. The wrapper at `0x0054a9d8` scales both inputs by 1/256, calls `0x0054d120` and multiplies the output by 256 before the producer sees it.
- **Routing** is not determined by the class alone. The helper named `_voice_assist_set_freq` at `0x00549cdc` requests selector 1 only for class 2 with first argument `0x16`. The other three combinations of class 2 / other and `0x16` / `0x46` request selector 0. An already matched internal state can skip the request. When control 2 is handled with a nonzero stage, stages 2–7 supply `0x46` and other stages supply `0x16`. These numbers are not measured clock rates.

## From the transfer function to a mode recommendation

The FIR constructor stores a pointer at `F+0x18c` after calling `anc_optimal_tf_create` (`0x004c1618`) at `0x004c3c2c`. At the observed 32,000/240 configuration it sets a length of **512** and **257** bins. Conditional calls at `0x004c47aa/0x004c4802` take stages 2 and 4 into `anc_optimal_tf_process` (`0x004c188c`) with internal selectors 1 and 3 respectively. They use distinct processor objects at offsets `+0x2c/+0x30` in the transfer-function context.

The getter at `0x004c6624` branches to `0x004c1aa0`. The two complex spectra are learned model weights, not FFTs of the raw input lanes. For paired values from those spectra the arithmetic at `0x004c1af8..0x004c1b52` computes the magnitude of the first divided by the second, for nonzero denominators. The constructor at `0x004c1730..0x004c174e` computes integer limits `floor(200 × 512 / 32000) = 3` and `floor(400 × 512 / 32000) = 6`. The upper limit is **exclusive**. Thus the average at `0x004c1d96..0x004c1dda` uses indices **3, 4, 5**, corresponding to 187.5, 250 and 312.5 Hz. It averages **20 × log-like function of each magnitude**, not the logarithm of their mean.

The constants and bit operations in `0x0054f12c` fit a fast log₁₀ approximation. A double-precision algebraic model built from its six constants differs from log₁₀ by less than 0.00003 on seven positive examples. This is a spot check, not an error bound for the firmware.

At `0x00549e84` the Tonly selector subtracts the calibration term `20 × log_like(float_at_B+0x2c / 512)` from the average. It compares the absolute distance to four [reference points](sensor2-dsp-tables.md#anc-mode-references-and-local-clamp): **−13.3, −12.1, −10.8, −9.9**, rounded to tenths. The first comes from local literal `0x00549fa0`. The table at `0x203051d4` (file `0x1e5d34`) holds the same first value, but this loop reads only indices 1–3. The initial best distance is 100 with mode 1; only a strictly smaller distance replaces it. Ties favor the earlier candidate. A nonzero byte at `0x2031b790` overrides the selection with that byte plus one. Mode 1 skips the handoff; otherwise the call at `0x00549f68` passes the low byte, 4 and 0 to `0x00549e2c`. This result is distinct from the input mode class and does not prove a change on the earbuds.

## Reproduce

```sh
python3 analysis/verify_sensor_callbacks.py unpacked.bin
```

The [read-only checker](../analysis/verify_sensor_callbacks.py) verifies the image digest, twelve direct calls with names, the five capture slots, allocation tables, CP dispatch, selected FIFO and mode branches, and the spectral constants. It does not execute the image, identify physical channels or verify which routes are active on a device.
