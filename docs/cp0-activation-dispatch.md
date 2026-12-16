# CP0: what CONV1 does with the activation result

English | [Русский](cp0-activation-dispatch.ru.md) · [CONV1](cp0-conv1-operator.md) · [Ten selector entries](xip-codec-worker-labels.md#from-a-local-layer-to-an-activation-routine)

In stock 1.1.0.90 a zero return from the CP0 CONV1 callback does **not** show that an activation transformed the samples. Three post-convolution paths call a method, then write their own zero to r0. The selector-9 path is a concrete example: the local softmax-labelled method reports a diagnostic and returns `0x80000010`, but the caller does not return that word.

## The selector and the three calls

At `0x00208536/0x00208544` the setup copies a word from record +8 to instance +`0x0c`. Its upper halfword, now at instance +`0x0e`, is passed to the resolver at `0x0020856e..0x00208570`. The resulting method pointer is stored at instance +`0x40` at `0x00208576`. Of the ten table entries, **seven** return nonzero method pointers. Selector 0 returns null directly; 2 and 3 do so after the diagnostic. This is a count of addresses, not seven verified sample transforms.

After the convolution call at `0x00208dce`, the worker reads the halfword again. Zero branches to the return-zero path without this activation call. On the checked method paths r0 and r1 point to the source and destination descriptors at SP+`0x24` and SP+`0x30`. Both counts come from the same product. The source tag is fixed at `0x0403` and the source buffer comes from instance +`0x28`. The third argument differs:

| Selector with a method | r2 at the call | Call → local zero |
| --- | --- | --- |
| 1, 4, 5, 6, 8 | Zero | `0x00208e2c` → `0x00208e2e` |
| 7 | SP+`0x3c`: three halfwords and a separate word at SP+`0x44`; no use inferred for the gap. | `0x00208ebc` → `0x00208ebe` |
| 9 | SP+`0x3c`: two halfwords copied from the record addressed by the pointer at r7+`0x1c`. | `0x00208ede` → `0x00208ee0` |

For selector 6 the ReLU-labelled entry at `0x00208fac` reads the source tag. The fixed source tag above takes the branch at `0x00208fb6` straight to a zero return at `0x00208fc0`. It performs **no sample reads or writes on this path**, not a clamp to zero. Selector 8 points at the two-instruction zero return at `0x00208eec`. Selector 9 points at the diagnostic path at `0x00208ef0`; it does not calculate softmax here. The other paths have separate [QCVT](cp0-qcvt-conversion.md), [sigmoid and tanh](cp0-quantized-activation.md) and [PReLU](cp0-prelu-quantization.md) reports. None of these local results identifies an active preset or excludes another implementation elsewhere.

## Checked file spans

Six 12-byte pools at `0x026028/0x0260c8/0x0260f8/0x026144/0x026194/0x0261e4` contain a name pointer, a format pointer and a status word each. The 12 bytes starting at `0x026230` hold the selector-9 pointer and two resolver diagnostic pointers. The words at `0x026244/0x02624c` are the selector-6 and selector-8 pointers. Together these account for **92 bytes** in CP0. The seven referenced names occupy **89 bytes** in Main XIP, `[0x207118,0x207171)`, including internal alignment and the last terminator but no trailing padding. Previously recorded format strings, switch bytes and four other method pointers are not counted again.

Run `python3 -B analysis/verify_cp0_activation_dispatch.py unpacked.bin`. The [checker](../analysis/verify_cp0_activation_dispatch.py) uses Capstone 5 on the pinned image and never executes the firmware.
