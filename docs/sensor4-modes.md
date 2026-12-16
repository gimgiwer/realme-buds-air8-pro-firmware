# Sensor segment 4: ANC frame geometry, FFT and noise state

[Русский](sensor4-modes.ru.md) · [Firmware map](firmware-map.md) · [Sensor DSP](sensor-dsp.md)

Static analysis of the unpacked **1.1.0.90** image. Addresses below are even Thumb execution addresses unless marked as unpacked file offsets. File ranges are half-open. None of the observed branches has been exercised on an earbud. Reproduce the checks with `python3 analysis/verify_sensor4_modes.py path/to/unpacked.bin` (Capstone).

See also: [Sensor hub ANC constants](sensor4-anc-constants.md).

## Secondary ANC frame geometry

The [FIR-LMS](sensor-fir.md) initializer at `0x004c3bdc..0x004c3bec` creates a secondary processor with **32,000 samples/s and a 160-sample block**, calls `0x004c6c2c`, and saves the returned context at FIR context `+0x60`. These 160 samples are not a count of the FIR-LMS coefficient taps.

The constructor stores the rate and block at its own `+0x10/+0x14` (`0x004c6c64`). The branch at `0x004c6c70` checks the unsigned range of `block - 10`; the 31-byte `TBB` at `0x004c6c72` handles exact block sizes 10/20/30/40 with transform lengths 20/40/60/80. Outside the table, block size 80 produces 160; **block 160 produces exactly 320** (`0x004c6ca6..0x004c6cb2`). Other sizes take the fallback at `0x004c6cba`, which calls the round-up helper `0x0054f070` and doubles the result. Using that fallback to infer 512 for the observed 160-sample caller would be incorrect.

At `0x004c6ce6..0x004c6cea` the constructor records the half-length and `transform_length - block` at `+0x20/+0x24`, respectively; both are 160 for this caller. The allocation size at `0x004c6d68` is `4 * (half_length + 1)` for that buffer, not for every allocation in the object. The constant at `0x004c6ef4` (binary32 ≈−2.4) is divided by a converted integer before a numeric helper call at `0x004c6e1e`; its return is stored at `+0x74`. The ≈0.8 constant at `0x004c7320` is used in weight normalization (`0x004c7052..0x004c7068`), not read as a user option.

The computed length also reaches the actual transform plan: `0x004c7170` loads `+0x1c`, calls `0x00557424` at `0x004c7174`, and stores the result at `+0xa0`. The latter allocates a 12-byte record with two real-transform plans (direction 0 at `0x0055743c`, direction 1 at `0x0055744c`) and the length at record `+8`. For this caller, that is a pair of 320-point real plans, each with a 160-point complex plan. The forward consumer is reachable from FIR via `0x004c5862/0x004c5872`: it loads `+0xa0` at `0x004c75f4`, calls `0x004c9cb0` at `0x004c75fa`, then reaches the real-spectrum worker through `0x004c9cba`. Separately, `0x004c83da/0x004c83e2` load the same record for the reverse path via `0x004c9d34`. This is not the independent 512-point [ANC mode scoring path](sensor-callbacks.md).

| Unpacked range | Proven data |
| --- | --- |
| `[0x1ee482, 0x1ee4a1)` | 31 unsigned-byte branch offsets; index entries 0/10/20/30 are 17/41/45/49, others 33 |
| `[0x1ee700, 0x1ee704)` | Binary32 `0xc019999a`, loaded at `0x004c6e06` |
| `[0x1eeb2c, 0x1eeb30)` | Binary32 `0x3f4ccccd`, loaded at `0x004c7052` and `0x004c70ba` |

## Factor-based FFT worker

This is separate from the [stored FFT coefficient tables](sensor-tables.md). The real-spectrum wrapper passes its half-length to `0x004ca380` at `0x004c9d74/0x004c9dc0`. Setup computes a storage requirement of `0x108 + 8*N` bytes (`0x004ca38e..0x004ca392`), stores the length and direction at `+0/+4`, fills two-word complex twiddles from `+0x108`, and writes factor pairs (radix, remaining length) from `+8`. At `0x004ca588` an 8-byte write advances to the next pair; quotient/remainder calculation at `0x004ca4d4..0x004ca4d8` supplies the subdivision. The evidence identifies a factor-based implementation, not a particular upstream library.

The wrapper path `0x004c9f36 → 0x004cb288 → 0x004ca5b8` reaches the worker. It recurses with the next factor pair at `0x004ca68e` when the remaining length is above 1; the terminal path copies the input. The worker's `TBH` at `0x004ca6ae` dispatches radix 2–5 to `0x004ca6bc`, `0x004ca740`, `0x004ca764`, and `0x004ca8d4`. For example, the radix-2 handler performs a complex multiply then adds/subtracts that result in the butterfly (`0x004ca6d0..0x004ca722`). The generic path at `0x004cab08` bounds radix to 2–17, requires a positive remaining length, and steps complex values by `remaining_length * 8` bytes.

| Unpacked range | Proven data |
| --- | --- |
| `[0x1f1dac, 0x1f1dc4)` | Three binary64 literals: 1.0, 0.0, and −2π; read in the setup path |
| `[0x1f1ebe, 0x1f1ec6)` | Four unsigned halfword branch offsets: 5, 71, 89, 273 |

## Noise scoring and state retention

This is the separate noise path described in [sensor result records](sensor-results.md), not the wind detector. The event constructor at `0x004c87cc` receives the live config pointer `0x2031b554`; at `0x004c89e0..0x004c89e8` it passes config `+0x50` to `0x004cb778` and keeps the new object at event context `+0xb8`. The noise object stores its parameter pointer at `+4` (`0x004cb7a4`). Consequently the values below are accesses to live parameter fields, not identified fixed flash or app defaults.

The reducer `0x004cb860` (event call `0x004c9190`) checks for a batch count equal to params `+0x28`. For finite values, it only accepts a batch whose peak is strictly below params `+0x24` (`0x004cb986..0x004cb992`). It updates two accumulators at noise context `+0x108/+0x10c` and accepted count `+0x11c`. When that count equals params `+0x2c`, it forms a weighted sum of the two means using params `+0xa4/+0xa8` and writes the score at context `+0x114` (`0x004cb9be..0x004cba04`).

The score branches by the **retained** state at context `+0xc` (`0x004cba08/0x004cba0c`); five table entries select state-dependent threshold logic. For example, state 0 uses parameter offsets `+4/+0x1c`, while state 1 uses `+4/+0x20/+0x14`. A tentative state at context `+0x10` does not take effect immediately: the later transition logic compares counters at `context + 0x90 + 20*current + 4*destination` against thresholds at `params + 0x30 + 20*current + 4*destination`. See destination 4 at `0x004cc214..0x004cc22a` and destination 0 at `0x004cc2ce..0x004cc2e4`. At `0x004cc380..0x004cc388` the commit path reads the tentative state, sets flag `+0x138`, and updates the retained field `+0xc`. The state IDs are not mapped here to user controls, display labels, or measured sound levels.

| Unpacked range | Proven data |
| --- | --- |
| `[0x1f321c, 0x1f3226)` | Five unsigned halfword branch offsets: 50, 628, 646, 674, 694 |
| `[0x1f3228, 0x1f3280)` | 22 binary32 words referenced by `VLDR` in the reducer |
| `[0x1f36f4, 0x1f3704)` | Four binary32 words referenced by `VLDR` in the reducer |
| `[0x1f38fc, 0x1f3914)` | Six binary32 words referenced by `VLDR` in the reducer |

The three branch tables and six literal ranges account for **209** typed data bytes. Following the three bounded dispatches adds **2,562** reachable Thumb candidate bytes in sensor segment 4 in this baseline. Reachability is not a function census; the remaining gaps are not classified by appearance.
