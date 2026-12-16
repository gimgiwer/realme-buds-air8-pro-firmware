# ANC-assist pending configuration: partial refreshes before the full copy

English | [Русский](xip-anc-assist-update-copy.ru.md) · [Configuration record](init-peripherals.md#anc-configuration-and-capture-controls) · [Core frame flow](xip-anc-assist-core.md)

Firmware **1.1.0.90** does not apply a pending `AncAssistConfig` by copying only the changed fields. Selected word comparisons trigger partial copies and, in two cases, a worker refresh. The complete **1,516-byte** record is copied afterward, even when all those words compare equal.

## When the pending pointer is used

The local attach at `0x0c0f70d6` loads `0x200cbccc` from unpacked file offset `0x0df0e4` and branches to `0x0c0e21c4`. Its store at `0x0c0e21c8` sets context offset +`0x5ec` to that pointer, without copying the record. The constructor handles the first copy separately: `0x0c1b4c3c..0x0c1b4c54` copies `0x5ec` bytes to the context prefix, initializes the pending slot and calls the gate updater.

After the frame word count matches context +`0x5f4`, `0x0c0e22f4` loads the pending pointer. If non-null, the frame path calls `0x0c0e21d0` at `0x0c0e2300`, then clears the pointer at `0x0c0e2306`. The startup-counter test comes afterward at `0x0c0e230a..0x0c0e2314`. Thus the update can run before spectral processing is eligible; it does not depend on the startup counter having reached its sentinel.

## What changes before the whole record is copied

Every comparison below is between a 32-bit word of the live context prefix and the word at the same offset in the pending record. In the actual order, a mismatch has the following effect. Intervals are half-open offsets from those two bases.

| Compared offset(s) | Partial copy or write on mismatch | Witness |
| --- | --- | --- |
| +`0x14` | `[0x74,0x84)` by four-word load and store | `0x0c0e21d2..0x0c0e21e8` |
| +`0x18` | `[0x84,0x94)` by four-word load and store | `0x0c0e21ec..0x0c0e21fe` |
| +`0x20` | `[0xe4,0x198)`, then [noise reset](xip-noise-assist-setup.md) at `0x0c0e25bc` | `0x0c0e2202..0x0c0e2208`, `0x0c0e22a4..0x0c0e22c6` |
| +`0x1c` | `[0x94,0xe4)` | `0x0c0e220a..0x0c0e221c` |
| +`0x28` | `[0x208,0x250)` | `0x0c0e2220..0x0c0e2232` |
| +`0x54` | One direct word store at +`0x54` | `0x0c0e2236..0x0c0e223e` |
| +`0x2c`, +`0x260`, +`0x2bc` | Any mismatch copies `[0x250,0x30c)`, then calls the [WD-side initializer](xip-wd-guarded-state-step.md) at `0x0c0e3404` | `0x0c0e2240..0x0c0e227c` |

The noise-reset call at `0x0c0e22c2` gets the live worker at +`0x6cc`, existing rate at +`0x5f8`, transform length at +`0x608` and the copy routine's return in the fourth argument register. Only then does control return to the +`0x1c` comparison. The WD-side call at `0x0c0e227c` gets the worker at +`0x648`, existing rate at +`0x5f8`, frame count at +`0x5f4` and the live context. That initializer's call at `0x0c0e340e` copies the `0xbc`-byte subrecord starting at context +`0x250` to the worker before continuing. These are local refreshes, not evidence that an external feature was selected.

Regardless of the comparisons, `0x0c0e2280..0x0c0e2288` calls the [byte-copy shim](ram1-utilities.md#memory-and-flash-support) for `[0,0x5ec)`. The updater then calls `0x0c0e2064` at `0x0c0e228e` to [derive gates](xip-anc-assist-config-prefix.md) from the now-copied context. A non-null function pointer at +`0x604` is called at `0x0c0e229e` with `r0`, `r1` and `r2` set to zero. The updater returns zero; the frame caller clears the pending pointer afterward.

For example, synthetic differences only at +`0x20`, +`0x1c` and +`0x2bc` cause the noise partial copy and reset first, then the +`0x94` copy, then the +`0x250` copy and WD-side initialization. The full copy and gate update still follow. The tail `[0x400,0x5ec)` participates in that whole-record transfer, but the copy does not identify its fields. This pass adds no byte-index ranges and makes no device observation.

The [read-only checker](../analysis/verify_xip_anc_assist_update_copy.py) pins the stock image, checks the instructions and their operands, and checks the order with host-side synthetic examples. It does not execute the firmware.

```sh
python3 analysis/verify_xip_anc_assist_update_copy.py unpacked.bin
```
