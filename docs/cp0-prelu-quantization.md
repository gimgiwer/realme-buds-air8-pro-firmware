# CP0 PReLU groups and signed 16-bit output

English | [Русский](cp0-prelu-quantization.ru.md) · [Activation selector](xip-codec-worker-labels.md#from-a-local-layer-to-an-activation-routine) · [Quantized sigmoid and tanh](cp0-quantized-activation.md)

In **1.1.0.90**, selector **7** in CP slot 0 returns a PReLU routine that applies per-position slopes on nonpositive binary32 values and writes signed 16-bit results. The group structure and output scaling are explicit in the compiled code. The compiled selector does not establish an active preset, and no model contents or device output are used here.

See also: [CP0 QCVT scaling and conversion](cp0-qcvt-conversion.md).

## The selected method passes a compact numerical interface

The existing selector table is read by `TBB` at `0x002090ce` with base `0x002090d2`. For selector 7, its byte `0x14` leads to `0x002090fa`, which loads Thumb pointer `0x00208fdd` from unpacked file offset `0x026248`. The PReLU entry `0x00208fdc` checks source tag `0x0403` and destination tag `0x0200` before the numerical call at `0x00209006` → `0x00202738`. These local tags are not Bluetooth formats.

The checked caller uses source and destination pointers from word +0 in their respective records. It passes the source's +4 word as element count **N** and the destination's signed halfword +`0x0a` as **Q**, both on the stack. The separate parameter record provides the binary32 slope pointer at +8 and an unsigned halfword **C** at +0, passed in the last two integer registers. The wrapper's successful branch returns zero after the worker call, not the output count.

## Complete groups, odd group tails and the partial last group

For ordinary **C > 0**, the worker computes **C × floor(N/C)** at `0x00202750..0x00202764` and subtracts it from N to derive the remainder. It processes each complete group with `C & ~1` paired values starting at `0x002027ba`. The source and slope cursors advance by 8 bytes per pair, and each group starts from the same slope pointer. When C is odd, `0x00202842..0x00202886` handles a separate scalar at slope and sample index `C & ~1`. The group loop advances by **4C** input and **2C** output bytes at `0x0020288a..0x00202894`.

The final incomplete group is a different loop, at `0x002028be..0x0020290c`. It starts the input at the end of the complete groups and also restarts the slope index at zero. For nonpositive values, `0x002028ce..0x002028de` computes the index by integer division and remainder and multiplies by that slope. This keeps the same slope order without reading a padded full group. The result is stored once per input as an adjacent halfword.

For finite normal audio inputs and an ordinary `0 ≤ Q ≤ 15`, the shared arithmetic is:

```text
gain = 2 ** (15 - Q)
for i in 0..N-1:
    x = input[i]
    z = x if x > 0 else b32(x * slope[i % C])
    y = b32(z * gain)
    biased = b32(y + (0.5 if y > 0 else -0.5))
    output[i] = sat16(trunc_toward_zero(biased))
```

Here `b32` means rounding to binary32. The slope multiply and the gain multiply are separate; so are the signed half-bias and integer conversion. In the pair loop these are visible at `0x002027c2..0x00202830`; the incomplete group uses its own multiply, bias, truncation and `SSAT #16` at `0x002028de..0x00202908`.

For example, **C=3**, **Q=13** and slope vector **[0.25, 0.5, 0.75]** with input **[2, −1, −1.5, −2, 1.125, −0.5, −0.5, −1.25]** yield **[8, −2, −5, −2, 5, −2, −1, −3]**. The first six values cover two complete groups with a scalar third position; the last two use slopes 0.25 and 0.5 again. A separate synthetic **C=1**, **Q=0**, slope **1** case sends **[−1, 0, 1]** to **[−32768, 0, 32767]**. The positive endpoint saturates after producing 32768. These are host computations, not a reconstruction of actual slopes from a model.

## Where the adjacent activations choose the output format

Related selector **4** reaches sigmoid, and selector **5** reaches tanh. Each normal branch requires source tag `0x0403`. Destination tag `0x0403` calls the binary32-output wrapper; destination tag `0x0200` reads signed Q at +`0x0a` and calls the signed-output wrapper. This establishes that those [quantized wrappers](cp0-quantized-activation.md) have static callers distinct from the float GRU path. It does not show that any of the selector values was active on hardware.

| Selector | Leaf and target | Float-output call → target | Signed-output call → target |
| --- | --- | --- | --- |
| 4, sigmoid | `0x002090ee` → `0x00209079` | `0x002090a2` → `0x00202a60` | `0x002090b4` → `0x00202a7c` |
| 5, tanh | `0x002090f2` → `0x00209029` | `0x00209052` → `0x00202aac` | `0x00209064` → `0x00202acc` |

## Checked file spans

The three directly read method pointers account for **12 bytes** in two half-open unpacked ranges: sigmoid/tanh in `[0x02623c,0x026244)` and PReLU in `[0x026248,0x02624c)`. This leaves the intervening selector-6 word and other neighboring data untouched.

The three proven wrapper entries add **672 candidate instruction bytes** to the CP0 static walk. The measured file ranges are `[0x01f860,0x01fa3c)` for the PReLU worker, `[0x026104,0x026144)` for its wrapper, and `[0x026150,0x026192)` and `[0x0261a0,0x0261e2)` for the tanh and sigmoid output-format wrappers. These are candidate instruction ranges, separate from the 12 typed data bytes.

The [read-only checker](../analysis/verify_cp0_prelu_quantization.py) pins the stock image and verifies the selector leaves, normal call arguments, numerical branches and host examples.

```sh
python3 analysis/verify_cp0_prelu_quantization.py unpacked.bin
```
