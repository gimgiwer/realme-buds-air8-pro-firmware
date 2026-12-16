# Initialized Elevoc weights and activation tables

[Русский](init-audio-state.ru.md) · [Initialized data map](init-data-map.md) · [CP model data](cp-model-map.md) · [CP slot-0 code](cp0-code.md)

Five exact data spans cover **4,940 of 5,024 bytes** in `0x242590..0x243930` of the unpacked **1.1.0.90** image. These are stored main initialized data, not a RAM readback. The mapping is `file = 0x23e104 + (RAM − 0x200c8180)`. File ranges are half-open. CP code addresses use the **slot-0** execution mapping.

| File range | RAM start | Structure |
| --- | --- | --- |
| `0x242594..0x242d88` | `0x200cc610` | 509 float32 post-filter weights |
| `0x242db0..0x242df8` | `0x200cce2c` | 18 source pointers for the ENN register-all helper |
| `0x242df8..0x243300` | `0x200cce74` | 322 float32 sigmoid lookup words, including both boundary values |
| `0x243300..0x243904` | `0x200cd37c` | 385 float32 tanh samples |
| `0x243904..0x243908` | `0x200cd980` | Zero word read as the adjacent value at the upper tanh endpoint |

The previously identified 32-byte ECNS vtable is not counted again. This pass leaves 52 other bytes of the interval without a new annotation; this includes the zero word immediately before the weight base.

See also: [Peripheral initializer records](init-peripheral-tail.md).

See also: [Mean-square operator and its constructor](xip-mean-square-operator.md).

## One weight stream, two directions

The 257-bin path sets its run count to 40 at `0x002067bc..0x002067c4`. Its run table at file `0x050130` supplies **40** `(first_bin, count)` pairs. Each interval ends at or before bin index 257 (exclusive); the counts sum to **509**, not 257. The intervals overlap, so the 509 weights are organized by run, not by unique bin. The sampled coefficients are all strictly positive and no greater than 1.

- At `0x00206cc0` and `0x00206cd0` CP passes weight base `0x200cc610` to a veneer leading to `0x0c105d24`. This helper forms one weighted sum per run. It advances the weight cursor by four bytes per coefficient at `0x0c105d4c` and advances the run table by eight bytes per pair at `0x0c105d60`.
- At `0x00206f6c` CP passes the same base to a veneer leading to `0x0c105d70`. That helper clears the target and adds each run value multiplied by its weights into the corresponding bins at `0x0c105db0..0x0c105dc2`. When several runs cover a bin, their contributions add. The operation is the **transpose** of the weighted gather, not its inverse.

This identifies the filter's coefficient stream without inspecting tensors in the model package.

## Sigmoid and tanh lookups

The slot-0 float wrappers at `0x00202a60` (sigmoid) and `0x00202aac` (tanh) share the helper at `0x00200b84`. For finite inputs the helper clamps to the wrapper interval, computes `t = (clamp(x, lo, hi) − lo) × scale`, takes `i = floor(t)` and returns `T[i] + (t−i) × (T[i+1]−T[i])`. The rounding-to-floor instruction is at `0x002081f8`; the adjacent reads and multiply-add are visible at `0x00200cca..0x00200cd6`. The GRU path calls the two wrappers at `0x002093f4` and `0x00209418`.

| Function | Clamped input | Grid | Checked initializer values |
| --- | --- | --- | --- |
| Sigmoid | −10 to +10 | 1/16 | Index 0 is stored as **0**, not logistic(−10). Indices 1–320 match the logistic curve within (4 × 10⁻⁸); index 321 is **1**. |
| Tanh | −6 to +6 | 1/32 | Indices 0–384 match tanh within (4 × 10⁻⁸). Index 385 is the separate **0** word that the adjacent read can load at +6. The interpolation fraction is zero there, so output at +6 is the last tanh sample, about **0.9999877**, not zero. |

The related wrappers at `0x00202a7c` and `0x00202acc` pass the same tables to `0x00200cec`, which scales by a supplied power of two, rounds and saturates to signed 16-bit. This output format describes internal DSP values, not the negotiated PCM width of Bluetooth audio.

## The 18-entry list and the four-entry list

The register-all helper at `0x0c108da8` loads the 18-pointer base at `0x0c108db0`. It copies a 12-byte record per new ID at `0x0c108ddc..0x0c108de8` into the registry at `0x20101968`. The loop's exact bound is 18 at `0x0c108df0`; it does not consume the next word. An already-registered ID with the same constructor is skipped, a different constructor for the same ID takes an error path, and the registry has space for 32 records. The helper's diagnostic says “x86 mode”; no native caller for this particular register-all entry was established. The list records compiled metadata; it is not evidence that all 18 operators were registered or used on the earbuds.

The separately traced [four-pointer CP registration](cp0-code.md) at file `0x24252c` names **CONV1, RESHAPE, GRU and VMUL**. Each points to the exact same descriptor that appears in the 18-entry list. The four pointers are not four additional unique operator IDs.

**Check:** `python3 analysis/verify_init_audio_state.py unpacked.bin`. It validates the image, the run lengths, the anchored consumers, the lookup formulas and the linked descriptors without executing firmware.
