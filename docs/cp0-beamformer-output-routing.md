# CP0 beamformer: prefix processing and final output routing

English | [Русский](cp0-beamformer-output-routing.ru.md) · [Stock route keys](cp0-voice-route-rows.md) · [104- and 160-bin instances](cp0-beamformer-phase-vector.md) · [Complex bin calculation](cp0-beamformer-complex-output.md)

The stock **1.1.0.90** slot-0 beamformer callback does not always return the array written by its 160-bin complex worker unchanged. It can extend that result with a suffix from the first input, or overwrite the entire output with a separate result. The following is the local static route for initialized buffers, not a physical channel assignment or a claim that either branch ran on a device.

See also: [CP0 alternate spectrum: power tracking and selection](cp0-beamformer-alternate-selection.md).

## Six bound slots

At `0x00205730..0x00205762` the callback reads payload pointers at descriptor +`0x08` from six bound slots in order. Let the input arrays be **X**, **Y**, **Z** and the outputs be **O0**, **O1**, **O2**. The labels only name positions. In the [stock CP route table](cp0-voice-route-rows.md) the six keys below all have domain 1 and format `0x0804`. A complex bin is an eight-byte pair.

| Role | Bound positions | Stock logical keys |
| --- | --- | --- |
| X, Y, Z | 0, 1, 2 | `0x0400`, `0x0402`, `0x0403` |
| O0, O1, O2 | 3, 4, 5 | `0x0800`, `0x0802`, `0x0805` |

The callback loads the unsigned count **N** from the halfword at +`0x4c` of the object reached through context +`0x04`, then computes `8*N` bytes. The two fixed-prefix branches below describe ordinary buffers with **N >= 160**. This read is not proof of any particular N at runtime. The disabled branch copies **X→O0, Z→O1, Y→O2** for the full count, as already documented in the route table report.

## Enabled callback sequence

1. At `0x00205784..0x0020579a` the control worker `0x002044f8` takes X in r2 and Y in r3. The callback stores the low byte of its returned flag in local state +`0x5d` and saves the full word for the later branch.
2. `0x002057a2` calls the separate 104-bin ANF with **Z, Y, O1** as its input, reference and destination. The next copy at `0x002057bc` fills O1 from Z starting at byte `0x340` = **104×8**, for **8×(N−104)** bytes.
3. `0x002057c8` calls the 160-bin worker with **X, Y, O0**. Both workers are called before the final route choice; this callback does not branch on their returned values. It branches on the previously saved control word at `0x002057cc..0x002057ce`.

| Saved control | Final O0 | Final O1 | Final O2 |
| --- | --- | --- | --- |
| Zero | 160-bin worker prefix; X at bins `[160,N)` | ANF prefix; Z at bins `[104,N)` | X at every bin |
| Nonzero | All N pairs copied from O2 | ANF prefix; Z at bins `[104,N)` | Output of alternate renderer `0x002046bc` |

For zero, `0x002057f2..0x002057fe` copies from X to O0 starting at byte `0x500` = **160×8**, for **8×(N−160)** bytes, and then the shared copy fills O2 with X. For nonzero, `0x002057d0..0x002057dc` passes X, Y, O2 and N to the alternate renderer. On its nominal loop the renderer writes one entire pair per bin to O2 (`0x002049a4..0x00204a0c`). The caller then copies **8×N** bytes from O2 over O0 at `0x002057e0..0x002057e6`; this is not a suffix copy. The callback returns zero locally at `0x002057ea` after the final copy.

For a synthetic **N=257** and distinct input and worker-output tags, the zero flag keeps 160 complex-worker pairs in O0 and adds 97 X pairs. O1 keeps 104 ANF pairs and adds 153 Z pairs in both branches. A nonzero flag leaves all 257 O0 pairs copied from the alternate renderer's O2 result. These are host buffer identities and lengths, not a hardware test or a model of either renderer.

All checked instructions and route rows were already mapped. No new data ranges or code roots are claimed. The [read-only checker](../analysis/verify_cp0_beamformer_output_routing.py) pins the stock image and witnesses the call order, the two suffixes and the full replacement.

```sh
python3 analysis/verify_cp0_beamformer_output_routing.py unpacked.bin
```
