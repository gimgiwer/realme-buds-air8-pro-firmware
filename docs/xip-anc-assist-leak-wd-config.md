# AncAssistConfig: WD thresholds and custom leakage setup

English | [Русский](xip-anc-assist-leak-wd-config.ru.md) · [Config layout](init-peripherals.md#anc-configuration-and-capture-controls) · [WD selector](xip-wd-kws-local-callbacks.md) · [Custom leak reader](xip-pnc-custom-leak-assist.md)

In **1.1.0.90**, the two selectors write mutually exclusive WD and custom flags into the same local `AncAssistConfig` record. The local worker uses the WD flag with a count gate and two magnitude thresholds. The custom flag takes a separate branch that contributes a different result byte. These observations describe compiled code and initialized values, not the selection on a device or a physical leakage threshold.

## Selector writes and reset arguments

The **WD** selector `0x0c0f7c04` writes 1 to config +`0x2bc` and 0 to +`0x2f8` (`0x0c0f7c16/0x0c0f7c1a`). The **custom** selector `0x0c0f7dbc` writes the reverse (`0x0c0f7dce/0x0c0f7dd2`). Both return the same mask `0x00080002`, so that return cannot distinguish them. Both words are zero in the initialized record. See the [pilot config](xip-anc-assist-pilot-config.md) for neighboring fields and the [guarded WD state step](xip-wd-guarded-state-step.md) for a separate result consumer.

The local reset `0x0c0e3404..0x0c0e340e` copies `0xbc` bytes starting at config +`0x250` to the worker. From the copied words it tests config +`0x260` first, then +`0x2bc`, then +`0x2f8` for equality to 1 (`0x0c0e34d6..0x0c0e34fc`). The first two conditions share the branch at `0x0c0e3502`. When its separate byte guard is zero, it passes binary32 1 and **half** of config +`0x2e8` as float arguments to `0x0c0e3ba0`. The latter argument is binary32 **0.35** in the initialized preset (`0x3eb33333`), not 0.7.

In the custom arm, `0x0c0e3528..0x0c0e353a` passes the binary32 word +`0x308` and literal 4 as the two float arguments; it also passes the raw +`0x300`, +`0x304` and +`0x2fc` words as integer-register arguments. Their initialized values are, respectively, `0x2c21d92c`, 0 and 2, and the float word is +0. The helper stores the arguments at `0x0c0e3bb4/0x0c0e3bd4/0x0c0e3bda/0x0c0e3bea/0x0c0e3bee`; it also stores the binary32 conversion of the unsigned `W+0x0c` word shifted left three bits, and its binary32 reciprocal (`0x0c0e3ba0..0x0c0e3bc2/0x0c0e3be4`). This proves the reading and forwarding of those config fields, not that the helper invokes the address-like word.

## Count gate, WD magnitude and separate custom byte

At the completed-group branch `0x0c0e382e..0x0c0e3834`, the worker shifts its stored float history, resets its within-group counter, and increments the completed-group count `W+0xb54` (`0x0c0e387c..0x0c0e38fc`). A local selector word chooses **(3, 3)** from config +`0x2d8/+0x2dc` or **(4, 12)** from +`0x2e0/+0x2e4` (`0x0c0e3910..0x0c0e391e/0x0c0e3ae8`). The worker compares the count against the **sum**, not either count alone. With config +`0x2bc` nonzero and count equal to the sum, it sums magnitudes over the newest **first-count** floats including the just-added value, divides by first-count and stores the binary32 mean at `W+0xb60` (`0x0c0e3934..0x0c0e3978`). For the stored count pairs this is a 3-value mean on completed group 6, or a 4-value mean on group 16. These are counts of the local reduction, not milliseconds.

A separate mode word selects threshold pairs +`0x2c0/+0x2c4` for 0, +`0x2c8/+0x2cc` for 1, or +`0x2d0/+0x2d4` otherwise (`0x0c0e3970..0x0c0e399e/0x0c0e3b42..0x0c0e3b58`). The stored high/low values are **1/0.5** for every pair. For finite inputs the saved WD status at `W+0xb48` is **1** for mean ≥ high, **2** for mean < low, and **0** otherwise. The returned middle byte signals that this WD calculation ran, not the status itself (`0x0c0e39a2..0x0c0e39aa/0x0c0e3b5a..0x0c0e3b62/0x0c0e3846`).

With custom +`0x2f8` nonzero, a separate counter `W+0xb58` increments once at each completed-group branch. The first four such groups contribute **0** to result bits 16–23. From the fifth, the local phase word maps 0 → **2**, 1 → **1**, other → **4**. With the custom flag off the byte is **4** on that branch (`0x0c0e3900..0x0c0e390c/0x0c0e39ac..0x0c0e39ce/0x0c0e3b0e/0x0c0e3b64/0x0c0e384a`). This byte is separate from the WD status and from the downstream [custom scalar calculation](xip-pnc-custom-leak-assist.md).

## Checked file spans

Offsets are in the unpacked file, from config base `0x241c50`. These **68 bytes** were inside the already bounded config block; the spans promote only directly read fields. In particular neither the three words after +`0x2e8` nor the data starting at +`0x30c` are typed here.

| Unpacked range | Fields |
| --- | --- |
| `[0x241f0c, 0x241f3c)` | +`0x2bc` WD flag, six binary32 thresholds, four group counts, binary32 reset scale |
| `[0x241f48, 0x241f5c)` | +`0x2f8` custom flag, +`0x2fc/+0x300/+0x304` forwarded words, +`0x308` binary32 argument |

Run `python3 -B analysis/verify_xip_anc_assist_leak_wd_config.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_anc_assist_leak_wd_config.py) pins the data and code and checks the boundary cases on synthetic host values only.
