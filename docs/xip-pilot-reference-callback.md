# ANC-assist pilot reference: callback, count and rate handoff

English | [Русский](xip-pilot-reference-callback.ru.md) · [Local quarter-wave table](xip-pilot-quarter-wave.md) · [Pilot config words](xip-anc-assist-pilot-config.md)

Stock **1.1.0.90** contains a local reference-rendering callback with an explicit byte-to-word count, a separate rate argument and two distinct gates for setting and using that argument. This is static callback linkage, not evidence that the callback ran or that the reference reached a physical output.

## Callback and buffer counts

The setup at `0x0c0f5b08` stores its float scratch pointer into `0x200e7b10` at `0x0c0f5b42`. The scratch request at `0x0c0f5b20` is **4,320 bytes**. The descriptor separately gets its buffer extent from the word at `0x200ca854` (initialized to **8,640 bytes** at file `0x2407d8`), together with a rate field of **48,000**, one channel and a width field of **24** (`0x0c0f5b2e..0x0c0f5b5c`). The Thumb value `0x0c0f5725` is loaded at `0x0c0f5b52` and stored as descriptor +`0x18` at `0x0c0f5b5a`; the descriptor is then passed to the existing local audio entry at `0x0c0f5b6e`. Neither the full descriptor extent nor the scratch request is a measurement of a callback length.

The callback entry is `0x0c0f5724`. For an input byte count **B**, `0x0c0f5728` takes the unsigned shift **N=B>>2** and `0x0c0f5732` passes the float scratch pointer and N to `0x0c0f7138`. The return loop reads exactly N binary32 words of scratch and converts them to signed 32-bit words with `VCVT.S32.F32` (truncate toward zero for ordinary representable values), then returns the original B (`0x0c0f5736..0x0c0f5756`). The 24-bit field in the descriptor and the four-byte writes in this callback describe different things; the writes do not implement a separate 24-bit saturator.

## Rate setter and local render gate

The constructor call at `0x0c0f6ece` passes **16,000** and processing length **120** for the [local ANC processing state](xip-noise-assist-setup.md#when-the-band-setup-runs). After storing the resulting state, `0x0c0f6ed6` calls `0x0c0f6374`, which returns **48,000**, and `0x0c0f6ede` passes that value to the separate setter wrapper `0x0c0e24d4`. It only calls `0x0c0e3558` when the state word at +`0x2c` **equals 1** and the worker pointer at +`0x648` is non-null. The setter stores that 32-bit argument into worker +`0xb5c` at `0x0c0e355c`. The worker reset also initializes +`0xb5c` to **48,000** (`0x0c0e34d2/0x0c0e34ea`).

By contrast, the render wrapper `0x0c0f7138` forwards a non-null context to `0x0c0e24f0` with the scratch pointer and word count. Rendering reaches `0x0c0e2506` when the worker exists and either state +`0x2c` is **nonzero** or the separate update latch read through `0x0c0e3c60` is **nonzero**. If the context exists but this render gate does not pass, `0x0c0e2516..0x0c0e2526` clears **4N bytes** of scratch and a separate state byte. If the context pointer itself is null, `0x0c0f7148` simply returns from that wrapper; it does not take the fill branch there.

The render callee at `0x0c0e3564` reads worker +`0xb5c` and calls `0x0c0e3c6c` with scratch, N and that value **R** (`0x0c0e3566..0x0c0e3570`). Its first quotient-and-remainder work is precise: `G = ((uint64_t)R * 0x10624dd3) >> 41`, `q = N / G`, `rem = N − q*G` for the nonzero checked G (`0x0c0e3c6c..0x0c0e3c88`). With R=48,000, G is **6**. For a host example only, B=4,320 gives N=1,080 and q=180 with zero remainder. The subsequent local calculation is separate from the byte-count conversion and does not make the **500** table positions a physical frequency or timing measurement.

## Checked file spans

The three directly read pointer words below contribute **12 bytes**. The scoped registration initializer terminal at `0x0c0f5b82` calls the already verified nonreturning helper `0x0c0f575c`; stopping there removes the false fallthrough over the registration literals. Shared gate, rate and arithmetic literals are witnesses only.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0dd758, 0x0dd75c)` | Scratch-slot pointer at callback entry `0x0c0f5726`. |
| `[0x0ddb94, 0x0ddb9c)` | Setup's scratch-slot address and callback Thumb pointer, read at `0x0c0f5b3e/0x0c0f5b52`. |

Run `python3 -B analysis/verify_xip_pilot_reference_callback.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_pilot_reference_callback.py) pins the stock image and operand flow and tests the count arithmetic on the host without running firmware.
