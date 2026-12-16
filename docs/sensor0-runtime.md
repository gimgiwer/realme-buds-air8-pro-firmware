# Sensor runtime: audio callbacks, FIR stages, and idle paths

[Русский](sensor0-runtime.ru.md)

Static analysis of unpacked 1.1.0.90. File spans are half-open.
This pass adds 11 disjoint data annotations (205 bytes), resolves
ordinary callback roots, and refines the instruction walk. It does
not measure real-time load, verify audio output on an earbud, or
identify physical microphone channels.

See also: [Sensor DSP dispatch tables](sensor4-modes.md).

See also: [Sensor hub numeric helpers](sensor0-numeric-math.md).

See also: [Sensor PCM: three stream wrappers and sample counts](sensor-stream-pcm-contract.md).

## Audio callbacks resolved by user ID

The capture dispatcher `0x00549188` uses its bounded table at
`0x0054919c`: IDs **0, 3, 4** take the literal at `0x005491a6`;
ID **2** still uses the [FIR-LMS table](sensor-callbacks.md);
ID **1** takes the unsupported branch. The playback dispatcher
`0x005491d8` checks IDs in `0x005491e8`–`0x005491f8`:
**0, 3, 4** take the literal at `0x005491f0`, **1** takes the
literal at `0x00549202`, and **2** takes the error branch.
These IDs are internal users, not UI modes.

| Diagnostic stream name | Table VA (file span) | Open / close / set config / control / process entries |
|---|---|---|
| `CALL_TX` | `0x2030499c` (`[0x1e54fc, 0x1e5510)`) | `0x00548d1c`, `0x00548e80`, `0x00548fb4`, `0x00548fcc`, `0x00548ec8` |
| `CALL_RX` | `0x203049b0` (`[0x1e5510, 0x1e5524)`) | `0x00548dd4`, `0x00548ea4`, `0x00548fe4`, `0x00548ffc`, `0x00548f40` |
| `AUDIO_RX` | `0x20304a5c` (`[0x1e55bc, 0x1e55d0)`) | `0x00549014`, `0x005490c0`, `0x00549158`, `0x00549170`, `0x005490e4` |

Each table contains five 32-bit Thumb pointers, stored with bit 0
set. The adjacent local literal ranges
`[0x1d2060, 0x1d2078)` and `[0x1d20a8, 0x1d20bc)`
hold the dispatch diagnostics and table pointers. They are data,
not additional functions.

Each opened stream saves its 32-byte audio configuration in a
separate RAM slot. The processors use only the first input lane
pointer and select behavior from the saved `sample_bytes` word.
For width 2, the `CALL_TX` loop copies signed halfwords as
halfwords at `0x00548f1e`–`0x00548f26`. For width 4, it
arithmetic-right-shifts each input word by one before storing
(`0x00548ef8`–`0x00548f02`). The two receive processors
copy both widths without this shift (word stores at
`0x00548f78` and `0x0054911c`). Other widths take the branch
without a PCM copy in these callbacks. This is a distinction between
these particular sensor callbacks, not a claim about all voice
processing, actual bit depth, or call ENC on the main MCU.

## The transfer estimator's repeatable FIR stage

The transfer estimator at `0x004c188c` bounds its unsigned
selector to 0–4 at `0x004c18e0`. Its five-entry `TBB`
at `0x004c18e6` has bytes `[3, 25, 3, 45, 3]` in
`[0x1e90f6, 0x1e90fb)` (segment 4). Selector 1 reaches
`0x004c191c`; selector 3 reaches `0x004c1944`; 0/2/4
share the state-update exit. The selector-3 branch calls
`0x00541b98` at `0x004c1960` and subtracts that predicted
block from the second input copy through `0x005422a4`.
It then scales the residual and the third input copy by **1/32**
(`0x004c1970`–`0x004c198c`) before the second estimator.

For the known 32,000/240 setup, the constructor
`0x004c1618` allocates 240 coefficient words and 479 state
words. Initialization `0x004c1784` → `0x00541fa8` sets
the tap count and the two pointers, and clears
`(tap_count + block_size − 1) × 4` state bytes.
The float routine at `0x00541b98` appends the input after the
`tap_count − 1` history samples, then uses a sliding dot
product over state and coefficients; its main loop produces
eight outputs at a time (`0x00541e5c`–`0x00541e78`).
The remainder loop at `0x00541ec6`–`0x00541ef6` produces
one output per position. The final copy at `0x00541efa`
and onward retains `tap_count − 1` state samples for the next
block. The zero accumulator literal at `0x00541fa4` is the
four bytes in `[0x1cae44, 0x1cae48)`. This filter is not the
separate 160-tap [FIR-LMS coefficient bank](sensor-fir.md).

## Stream profiler and nominal runtime roots

The three open callbacks pass `1000 × frame_len / sample_rate` as the frame duration in milliseconds to `stream_mcps_start` (`0x005492ec`). It has at most five named records, each 40 bytes, at `0x20313298`. At `0x00549380`–`0x005493ac` it truncates the configured reporting duration divided by the frame duration to obtain N, and stores the frame duration in microseconds. The callbacks pass a 3,000 ms reporting parameter; this defines an integer frame count, not a stopwatch reading.

The [separate FIR wrapper](sensor-fir-stream-profiler.md) times the entire invocation once, even when it processes multiple blocks.

The post helper `0x005494e4` updates the minimum, maximum, sum and count. The first report includes N+1 estimates but divides their sum by N, so the reported average can exceed the maximum. See [the timing calculation and counter reset](sensor-dsp-reporting.md). The local literal pools are `[0x1d229c, 0x1d22bc)` for start and `[0x1d24e4, 0x1d2508)` for post. These are static findings about profiling, not measurements of audio latency or achieved MCPS.

Additional entry points for the static walk:

- Bridge RX/TX thread entries `0x00545790` and `0x00545694`
  and timer entry `0x00546e10` come from the already verified
  [runtime object descriptors](sensor2-data.md).
- The idle entry `0x0054f9dc` is supplied by the odd literal
  `0x0054f9dd` at `0x00551a14` before the thread creator
  call `0x00551a16`. It enters the nominal idle helper
  `0x00556d30` from `0x0054fa02`. The timer arithmetic at
  `0x0054fa0e`–`0x0054fa16` uses unsigned reciprocal
  division by 1,000: keep the high word of multiplication by
  `0x10624dd3`, then shift it right by 6. This is the literal
  at `[0x1d8924, 0x1d8928)`, not a clock calibration result.
- FIR's CP runtime supplies the odd `accel_main` pointer
  `0x0054f5bd` at `0x0054f6f4`; the call at `0x0054f6fa`
  stores it through the ordinary CP startup helper. The entry
  `0x0054f5bc` sets up the runtime around the already documented
  [task 8 dispatch](sensor-callbacks.md#how-a-frame-reaches-cp-task-8).
  Its caller's five setup literals are in `[0x1d85f4, 0x1d8608)`.

The walk also suppresses fallthrough at five audited diagnostic-stop
calls in these routines. At `0x005491b2`, `0x005491ba`,
`0x005493f6`, `0x00549638`, and `0x00549640` the target
`0x00543298` proceeds through `0x005432e6` into a handler
with no local return and a terminal self-loop at `0x00543940`.
Previously the walk followed those calls into referenced literal data.
Against commit `e48389c`, the result is 8,320 newly reached
candidate bytes and 78 removed false candidates, for a net
increase of 8,242. Sensor segment 0 has 77,290 walked bytes;
segment 4 has 69,758. These are byte-set results for the bounded
static walk, not a census of all executable or active code.

```sh
python3 analysis/verify_sensor0_runtime.py unpacked.bin
```

The checker reads bytes and disassembles anchor instructions,
without executing or modifying firmware.
