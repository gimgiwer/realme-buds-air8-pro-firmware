# Sensor FIR: local controller snapshot and diagnostics

[Русская версия](sensor-fir-controller-snapshot.ru.md)

The local FIR worker in 1.1.0.90 distinguishes a periodic “keep” message, a distinct “change” comparison and a retained controller snapshot. These are separate decisions. The following trace stops before selecting the next processing branch and does not infer a change to a physical filter from any of the messages.

## Current candidates versus retained fields

The [ordinary FIR caller](sensor-fir.md) invokes `0x004c4560` at `0x004c0824` with the current stage and a controller pointer. Here we follow invocations that reach the local projection after the startup and length checks. The constructor sets retained flag `F+0x190` and counter `F+0x1bc` to zero at `0x004c3bf2` and `0x004c3c04`. At `0x004c3bf6` it also passes `F+0x194` to `0x004c87b8`, which zeros its first two words and low byte of the third before writing the later fields.

At `0x004c45c8..0x004c45dc` the processor copies five 32-bit words from the supplied controller into `F+0x1a8` through `F+0x1b8`. The two decisions below refer to the following subset after local stage handling. The names come from the arguments to the three diagnostics, not from assumptions about physical controls.

| Diagnostic value | Current source | Retained field |
|---|---|---|
| Pz | Byte `F+0x1a8` | Byte `F+0x194` |
| Sz | Byte `F+0x1a9` | Byte `F+0x195` |
| W | Byte `F+0x1ab` | Byte `F+0x197` |
| `fir_update_flag` | Local Boolean in `r6` | Byte `F+0x190` |
| `fir_flag` | Full word `F+0x1ac` | Full word `F+0x198` |
| `fir_open_again` | Low byte at `F+0x1b0` | Byte `F+0x19c` |

The per-stage projection at `0x004c45d2..0x004c4630` first clears Sz if `F+0x1c2` is nonzero. Stage 2 then forces Sz to zero without clearing Pz. Stage 4 clears Pz but otherwise preserves the current Sz; other stages reaching this code clear both. W is cleared and `r6` is zero on the usual branch. The exception is stage 7 with latch byte `F+0x1c1` zero: the branch `0x004c461a` reaches `0x004c4838..0x004c4850`, preserves W and uses `r6 = (W != 0)`. This derived Boolean is not the full `fir_flag` word.

## Two predicates and one independent counter

The “keep” diagnostic at `0x004c464e` is selected when the prior counter is zero, before any equality test. The next comparison at `0x004c4652..0x004c467c` tests the candidate Pz/Sz/W bytes and derived flag against the corresponding old values. Any mismatch reaches the “change” call at `0x004c4698`. Both calls can therefore run on one invocation.

The counter update at `0x004c46a6..0x004c46be` computes old+1 and substitutes zero only when **old > 400**, unsigned. With a zero seed and uninterrupted visits to this block, invocation 401 takes 400 to 401, invocation 402 takes 401 to 0, and invocation 403 is the next “keep” opportunity after invocation 1. That is a period of 402 visits to this block, not a time interval or a count of physical actions.

The derived flag always goes to `F+0x190` at `0x004c46c2`. The separate snapshot comparison at `0x004c46c6..0x004c46ec` checks the same three candidate bytes and the **full** `fir_flag` word. If those match, it tests only whether current `fir_open_again` is nonzero; it does not read old `F+0x19c` in that decision. The taken path logs the current values at `0x004c470a`, then stores the Pz/Sz pair as a halfword, W as a byte, the full flag as a word and `fir_open_again` as a byte at `0x004c470e..0x004c472a`.

```c
if (count == 0) log_keep(Pz, Sz, W, update);
diff = Pz != old.Pz || Sz != old.Sz || W != old.W;
if (diff || update != old.update) log_change(Pz, Sz, W, update);
count = count > 400 ? 0 : count + 1;   // unsigned, tested before increment
old.update = update;
if (diff || fir_flag != old.fir_flag || fir_open_again != 0) {
    log_current(Pz, Sz, W, fir_flag, fir_open_again);
    old.Pz = Pz; old.Sz = Sz; old.W = W;
    old.fir_flag = fir_flag; old.fir_open_again = fir_open_again;
}
```

In an isolated predicate test with a supplied cache and equal Pz/Sz/W, changing only the derived flag emits “change” without the snapshot stores. This test does not assume the supplied cache is reachable from startup. Changing only a higher byte of the full flag can instead store a snapshot without “change”. If all other inputs match, repeatedly supplying open-again byte 1 refreshes the snapshot every visit; the next byte 0 alone does not clear the retained 1. A separate path [uses that retained flag for local rearm](sensor-spectral-metric-readout.md); these logging and copy rules alone do not prove that the path runs.

## Checked file spans

| Unpacked range | Bytes | Direct reference and consumer |
|---|---:|---|
| `[0x1fa768,0x1fa7b2)` | 74 | “keep”, `0x202e053c` formed at `0x004c4640/0x004c4646`. |
| `[0x1fa7b2,0x1fa7fd)` | 75 | “change”, `0x202e0586` formed at `0x004c4688/0x004c468e`. |
| `[0x1fa7fd,0x1fa854)` | 87 | “curr_controller”, `0x202e05d1` formed at `0x004c46fc/0x004c4702`. |

These are 236 newly typed bytes in sensor segment 5, with exact NUL terminators. No new code roots or adjacent strings are inferred. The [offline verifier](../analysis/verify_sensor_fir_controller_snapshot.py) checks the pinned image and ordinary synthetic projection, counter and snapshot cases without executing the firmware.
