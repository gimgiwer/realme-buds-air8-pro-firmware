# WD lifecycle callback: guarded state step

English | [Русский](xip-wd-guarded-state-step.ru.md) · [WD and KWS slots](xip-wd-kws-local-callbacks.md) · [Initialized scalar records](init-peripheral-tail.md)

In **1.1.0.90** WD's separate lifecycle callback can set a local scalar's target to zero and choose a signed step toward it. It does not write the current value itself. The ordinary step reader later compares the residual before updating the scalar and can stop within a tolerance without snapping to the target. These are local state variables, not a measured amplitude, a device mode, or evidence that a call ran on hardware.

See also: [Pilot delay and trend thresholds](xip-anc-assist-pilot-config.md).

## Which callback reaches the helper

The [previously checked](xip-wd-kws-local-callbacks.md#setup-and-lifecycle-slots) WD second-table **+4** pointer at file `0x20593c` installs the odd address `0x0c0f7bf9`. The indexed read and call at `0x0c0f5ab0..0x0c0f5ab4` reach this slot, not second-table +0x0c or the frame callback at +0x1c.

The wrapper at `0x0c0f7bf8` calls `0x0c0f7178` and returns zero. The first helper reads the shared state pointer from `0x200f102c` and only forwards to `0x0c0e2530` when non-null. The second helper checks the word at state +0x2c; if nonzero, its call reaches `0x0c0e3578 → 0x0c0e42c8`. A return value of zero at the outer wrapper is not evidence that these guards passed or that the scalar changed.

## Initialization versus WD's update request

The local initializer at `0x0c0e3ba0` is called at `0x0c0e3520` and `0x0c0e353a` with a context word from +0x0c. It shifts that unsigned word left by 3 before converting to binary32; call the result D. It saves D at `0x0c0e3bc2`, initializes the current scalar to zero at `0x0c0e3be0`, saves the binary32 result of 1/D at `0x0c0e3be4`, and sets target 1 and the active byte at `0x0c0e3c08..0x0c0e3c0c`. The words present in the initially copied data are separate from these writes.

| State label | RAM address | Role in the checked paths |
| --- | --- | --- |
| D | `0x200ca77c` | Divisor written by the initializer and read by the WD helper. |
| x | `0x200ca780` | Current scalar; read, but not written, by the WD helper. |
| target | `0x200ca784` | Initialized to 1; set to 0 by the WD helper when its magnitude test passes. |
| step | `0x200deab8` | Initialized to 1/D; the WD helper can change its sign. |
| active | `0x200deabc` | Byte set to 1 on initialization and when WD posts the local update. |

For a finite current value x and ordinary positive D, the comparison at `0x0c0e42d2..0x0c0e42de` returns without writing when `abs(x) < epsilon`, where epsilon has binary32 word `0x38d1b717` (about 0.0001). Equality does not take this exit. Otherwise the helper sets target to zero at `0x0c0e42f2`, computes step = binary32 (−1/D if x is positive, +1/D if x is negative) at `0x0c0e42e0..0x0c0e4308`, and writes active=1 at `0x0c0e430e`. This changes the target, step and latch, not x.

## The reader tests a pre-update residual

In the local worker at `0x0c0e3c6c`, an active branch forms the binary32 residual `target − x` at `0x0c0e3d42` and checks its magnitude **before** adding a step. With residual magnitude below the same epsilon it clears the active byte at `0x0c0e3f98` and skips the update: no target value is substituted for x. Otherwise it chooses the lesser of residual and step for a positive step (`0x0c0e3d62`), or the greater for a nonpositive step (`0x0c0e41bc`), then adds that value to x at `0x0c0e3d66`. The worker has guarded writeback sites at `0x0c0e3f06` and `0x0c0e4212`. This is a local approach-to-target rule, not a timing or sample-rate guarantee for the outer callback.

For example, supplying the initializer word 16,000 yields D=128,000. With x=+0.25 the WD request produces step `0xb703126f`, and one admitted reader update produces x word `0x3e7ffdf4`. With x=−0.25 it produces step `0x3703126f` and next x word `0xbe7ffdf4`. These are synthetic inputs to the checked arithmetic, not measured operating values.

## Literal evidence

These half-open file ranges add **48 data bytes** and no code roots. Previously mapped configuration or table fields are witnesses, not retyped.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0cbc1c,0x0cbc20)` | Address at which the initializer saves D. |
| `[0x0cbc34,0x0cbc3c)` | Current and step addresses used by the initializer. |
| `[0x0cbc58,0x0cbc60)` | Target and active-byte addresses used by the initializer. |
| `[0x0cc314,0x0cc32c)` | Six directly loaded WD helper operands: current address, tolerance, target address, divisor address, step address and active-byte address. |
| `[0x0df184,0x0df188)` | Address of the shared state pointer used by the guarded WD wrapper. |

**Reproduce:** `python3 -B analysis/verify_xip_wd_guarded_state_step.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_wd_guarded_state_step.py) pins the stock image and witnesses the finite arithmetic and static calls without running firmware or accessing hardware.
