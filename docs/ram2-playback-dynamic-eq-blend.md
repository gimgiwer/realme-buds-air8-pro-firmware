# Playback dynamic EQ: request handoff and dry/wet blend

English | [Русский](ram2-playback-dynamic-eq-blend.ru.md) · [Gain and level updates](xip-dynamic-eq-gain-update.md) · [Preset](xip-audio-tail.md#three-band-software-dynamic-eq)

In stock **1.1.0.90**, the Main RAM2 playback wrapper passes a changed request to a local XIP setter. The setter treats the requested blend and the active flag as separate state. The signed-16 and 24-bit-in-word output paths then implement the same dry/wet blend and a separate release test. Here **dry** means the original sample at the local output stage, and **wet** means the corresponding filtered scratch word. Neither term identifies a physical output or proves that this processing ran on the earbuds.

See also: [Dynamic EQ lane selection and duplication](ram2-playback-eq-lane-adapter.md).

## From RAM2 request to the local blend target

At `0x002c4430..0x002c444e`, the RAM2 wrapper compares the request word at `0x200ce13c` with its remembered value at `0x200ce134`. When the two differ and the EQ object is present, `0x002c4444` calls through veneer `0x002c4650`, then stores the current request in the remembered word. The veneer reads the Thumb address `0x0c0def05` from file `0x0160e4`. The adjacent processing call at `0x002c4454` is separate from applying the request.

The setter at `0x0c0def04` compares the supplied request with the EQ active flag at **C+`0x2a0`** for state C. Equal values return without changes. A different request equal to **1** writes 1 to the active flag and binary32 1 to the blend target at **C+`0x2a4`** (`0x0c0def18..0x0c0def24`). A different request not equal to 1 instead writes target zero and leaves the active flag unchanged (`0x0c0def10..0x0c0def16`). Thus requesting zero is not itself the write that clears the active flag.

## Per-sample update and blend

The constructor puts binary32 1 in the target, zeros the configured channel weights beginning at **C+`0x2a8`**, and stores step **S** at C+`0x2b0`. It calculates S as one binary32 division of the stored **`0x3dcccccd`** (approximately 0.1) by the configured per-channel frame count converted to binary32 (`0x0c0de71a..0x0c0de74e`). This describes a per-word increment derived from a configured block count, not a time constant in milliseconds or a rule for a partial final block. The ordinary worker checks the frame dimension before processing.

In either active format, the update compares the **dimensionless blend target** with the stored thresholds `0x3f666666` (about 0.9) and `0x3dcccccd` (about 0.1). For target **strictly greater** than the first threshold it adds S to the current channel weight, capped at target. For target **strictly below** the second it subtracts S, floored at target. For the closed middle interval, including either equality, it holds the weight. The 24-bit comparisons are at `0x0c0deaa8..0x0c0dead4`, with the increase at `0x0c0dea32..0x0c0dea42`; the signed-16 counterparts are `0x0c0dede2..0x0c0dee0e` and `0x0c0ded6c..0x0c0ded7c`.

Using the **updated** weight w, the ordinary finite sample operation is:

```c
mix = fmaf(f32(1.0f - w), f32(dry), f32(wet * w));
out = sat_signed(width, round_ties_away(mix));
```

The wet multiplication rounds separately, while the dry multiplication is fused with its addition. The rounding instruction is `VRINTA`; the signed integer conversion and width saturation follow it. The two stores are at `0x0c0dea68..0x0c0dea78` for a 24-bit-in-word value and `0x0c0deda2..0x0c0dedb2` for signed 16-bit. For a synthetic four-word count, w starting at 0 and target 1 give w≈0.025 on the first update. With dry=0 and wet=±20, the mixture is ±0.5 and the stored result is ±1, not zero.

## When the active flag clears

After each mixed sample the worker checks the two fixed words at C+`0x2a8` and C+`0x2ac`. It clears active **only when both are strictly below S** in the checked finite path (`0x0c0dea7c..0x0c0dea9c` or `0x0c0dedb6..0x0c0dedd6`). Equality to S does not clear it. This is a fixed two-word test in the code, not a test of every possible channel or of the desired gain state. In particular it need not wait for both weights to be exactly zero, and this pass assigns no observed duration to release.

## Checked file spans

Three directly read spans add **16 bytes**. The previously typed request pointers, and the gain-update literals in the prior report, are not counted again.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0160e4, 0x0160e8)` | Thumb pointer read by the RAM2 request veneer at `0x002c4652`. |
| `[0x0c675c, 0x0c6760)` | Blend-step numerator read at `0x0c0de742`. |
| `[0x0c6b7c, 0x0c6b84)` | Both dimensionless target thresholds, read in the two width paths. |

Run `python3 -B analysis/verify_ram2_playback_dynamic_eq_blend.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_ram2_playback_dynamic_eq_blend.py) pins the stock image and local operand flow and checks synthetic rounding and release cases without executing firmware.
