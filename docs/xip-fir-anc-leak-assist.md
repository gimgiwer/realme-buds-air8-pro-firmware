# FIR ANC leak assist: selection and frame callback

English | [Русский](xip-fir-anc-leak-assist.ru.md) · [Registration pairs](init-audio-peripheral-state.md) · [Shared rate dispatcher](xip-assist-rate-dispatch.md) · [Custom leak calculation](xip-pnc-custom-leak-assist.md)

In stock firmware **1.1.0.90**, `fir_anc_open_leak` has a real configuration setter, but its own ordinary 16 kHz frame callback only checks for an ANC result member and returns zero. This is separate from the sampled averages and quotient in `custom_leak_detect`. Neither the names nor static registration establish that a device selected either route.

## Registration and selected configuration

The initializer at `0x0c0f7b14` supplies the label `fir_anc_open_leak`, the pair at RAM `0x200cbcbc` and an initial result word of zero to `0x0c0f621c` at `0x0c0f7b20`. Its returned slot index is saved at `0x200f6ca8` by `0x0c0f7b2c`. The call at `0x0c0f7b2e` passes the address of that saved index, the same name pointer and the pair to the second registrar at `0x0c0f61f4`. The second registrar reads the saved index at `0x0c0f61f8`; it does not look up the name. The two registrars read pair +0 and +4 at `0x0c0f622e` and `0x0c0f61fa`, respectively. The stored words select the **first** table `0x2c21d8f4` and **second** table `0x2c21d8d4`, in that order, although the second table precedes the first in the image.

For a selected first table, the reader at `0x0c0f55e2` invokes +0, ORs its return into the accumulator at `0x0c0f55e8` and keeps the low 20 bits at `0x0c0f55f0`. The FIR setter at `0x0c0f7ae0` calls the shared configuration getter at `0x0c0f70e8` (its expected size is `0x5ec`). The normal getter returns base `0x200cbccc`; the setter stores **1** to its 32-bit field +`0x5c` at `0x0c0f7ae8` and returns **1** (bit 0). The common defaults path loads the same base at `0x0c0f6f72` and clears +`0x58` and +`0x5c` together at `0x0c0f6f86`. First table +4 and second table +`0x0c` are null where the common readers at `0x0c0f561a` and `0x0c0f5654` check them.

The common configuration refresh shows how this field can reach the local DSP state, not what the field does there. With a non-null processing state, `0x0c0f70d6..0x0c0f70d8` passes the same base to `0x0c0e21c4`, which saves it as a pending source at state +`0x5ec` (`0x0c0e21c8`). The matching-length processing path loads the pointer at `0x0c0e22f4`. If non-null, it calls the refresh at `0x0c0e2300`, then clears the pending pointer at `0x0c0e2306`. The refresh uses the [byte-copy shim](ram1-utilities.md) to copy `0x5ec` bytes of the base record at `0x0c0e2280..0x0c0e2288`, including +`0x5c`. This is evidence for a copy, not a separately established arithmetic effect of that word.

## The frame callback does not measure leakage

The second table +`0x10` method at `0x0c0f7ad8` returns **16,000**. In the shared 16 kHz branch, `0x0c0f64d6..0x0c0f64e4` checks that the frame and rate slots are present and that the called rate method returns 16,000 before invoking +`0x1c` at `0x0c0f64ec`.

The FIR frame entry is `0x0c0f7af0`. It replaces the incoming frame argument with the name `anc` and calls `0x0c0f61c4` at `0x0c0f7af4`. It loads member +4 of the resulting record at `0x0c0f7af8` and tests that member at `0x0c0f7afa`. When the member is nonzero, instructions `0x0c0f7afc..0x0c0f7afe` simply return **zero**. The zero-member branch reaches the existing missing-result diagnostic terminal at `0x0c0f7b04`. The normal branch does not dereference the member, read PCM, compute an energy ratio or write a leakage result. The test is not a classification of the fit of an ear tip; see the [ear-scan scope note](hearing-and-ear-scan.md#leakage-a-separate-scalar-measurement).

## Checked file spans

These 44 bytes are **unpacked file offsets**, not runtime addresses. Only directly read entries or literal words are typed here. Other slots and already verified shared literals are not counted.

| File span | Meaning | Direct read or use |
| --- | --- | --- |
| `[0x0dfb08, 0x0dfb0c)` | Frame lookup key pointer | `0x0c0f7af2` |
| `[0x0dfb38, 0x0dfb44)` | Pair, registration label and saved-index addresses | `0x0c0f7b16/0x0c0f7b18/0x0c0f7b26` |
| `[0x2058e0, 0x2058e8)` | Second table +`0x0c` (null), +`0x10` (rate) | `0x0c0f5654/0x0c0f64da` |
| `[0x2058f0, 0x2058fc)` | Second table +`0x1c` (frame), first table +0 (selector) and +4 (null) | `0x0c0f64ea/0x0c0f55e2/0x0c0f561a` |
| `[0x241c40, 0x241c48)` | Initialized table pair | `0x0c0f622e/0x0c0f61fa` |

Run `python3 -B analysis/verify_xip_fir_anc_leak_assist.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_fir_anc_leak_assist.py) verifies the pinned image and instruction anchors without executing firmware.
