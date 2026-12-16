# Elevoc call DRC: gain curve and smoothing state

English | [Русский](xip-call-drc-gain.ru.md) · [Preset and gain overview](audio-gain.md#the-drc-preset-belongs-to-an-elevoc-configuration) · [RAM1 voice DSP](ram1-voice-dsp.md)

In **1.1.0.90** the Elevoc call dynamic range control (DRC) computes one target gain from the peak of a block, then moves the saved gain toward that target for each sample. It uses two sets of smoothing coefficients. The flag selecting the set persists across blocks in the middle part of the curve. This describes the compiled call module, not observed call audio or an always-on music limiter.

## Method and state ownership

The DRC registry prefix at file `0x206ef0` holds the table pointer `0x2c21eb40` and module ID `0x10800`. Its three Thumb targets are create `0x0c10524c`, process `0x0c105310` and configure `0x0c105108`. Create installs the same table at `0x0c1052b2` and allocates an individual state for each entry at `0x0c1052be`. The format wrapper gets the indexed state at `0x0c105370` and calls the float processing core via `0x0c105376 → 0x0c105698`. The checked 48-byte configure route loads the **first** state pointer at `0x0c10511c..0x0c105120`; that call alone does not establish that it updates every entry.

The core checks its own enable word; when it is zero, it copies the float samples only if the buffers differ and returns without processing the dynamics. For a finite nonempty enabled block, `0x0c1056ca..0x0c1056ec` finds the maximum absolute sample, not the mean or RMS. The code at `0x0c1056ee..0x0c105706` adds the stored epsilon (approximately 10⁻⁸), calls the logarithm helper, and multiplies the result by the binary32 constant for 20/ln(10). The table below describes the resulting level L for the checked preset.

## Gain request and persistent regime

The setter limits half the distance between the two thresholds to 1.0 at `0x0c105542..0x0c10555c`. For the preset (compression threshold −13 dB, expansion threshold −120 dB), both smooth transitions extend 1 dB each side of their threshold. The four edges are stored at state +0x2c (−12), +0x30 (−14), +0x34 (−119), +0x38 (−121).

| Finite level L, preset | Target correction before exponentiation | State +0x5c |
| --- | --- | --- |
| L ≥ −12 dB | `0x0c1057f8..0x0c105808`: (−13 − L) × (1 − 1/12), with stored binary32 slope | 0 |
| −14 < L < −12 dB | `0x0c105722..0x0c105752`: upper cubic evaluated by three fused multiply-adds, minus L | 0 |
| −119 ≤ L ≤ −14 dB | Zero correction; the tested branches do not write the flag | Unchanged |
| −121 < L < −119 dB | `0x0c1058ae..0x0c1058f4`: lower cubic evaluated by three fused multiply-adds, minus L, then lower-bounded | 1 |
| L ≤ −121 dB | `0x0c10583c..0x0c10586a`: lower-bounded (−120 − L) × (1 − 1/0.25) | 1 |

The cubics use the local level offset from their **lower** edge as t. Their stored coefficient groups are (a,b,c,d) at (+0x3c,+0x40,+0x44,+0x48) and (+0x4c,+0x50,+0x54,+0x58), respectively. The core evaluates `fmaf(fmaf(fmaf(a,t,b),t,c),t,d)` before subtracting L. It writes the two regimes at `0x0c105762` and `0x0c10582e`; neutral targets do not reset this history.

The low-side floor is loaded from preset +0x28 and saved at state +0x10. For these preset values it is **0 dB**: for example, L=−122 dB gives −6 dB before the floor on the straight branch; L=−120 dB gives −0.75 dB before the floor in the cubic. Both request unity gain before smoothing and the separate post-gain, while still marking regime 1. The core multiplies the chosen correction by 0.05 and then by ln(10), separately rounded, before exponentiation at `0x0c105764`.

## Coefficient choice and sample update

The setter generates four coefficients of the form exp(−ln(9)/(rate × time × 0.001)), with the integer rate–time multiplication occurring before conversion to binary32. It stores them at state +0x1c, +0x20, +0x24 and +0x28 in that order. The parameter times are 2, 100, 10 and 100. In the branches at `0x0c10576e..0x0c10577c` and `0x0c105870..0x0c10587e` a gain increase uses the second coefficient of the selected pair. A decrease **or equality** uses the first.

| Regime (state +0x5c) | Previous gain ≥ target | Previous gain < target |
| --- | --- | --- |
| 0 | +0x1c (time 2) | +0x20 (time 100) |
| 1 | +0x24 (time 10) | +0x28 (time 100) |

The coefficient is selected once for the block. The core's saved gain is at +0x64 and the separate post-gain is at +0x6c, about 3.162 for the stored +10 dB. The operations at `0x0c105782..0x0c1057ba` use the **new** gain for the current sample and retain the last gain without folding in the post-gain:

```c
float bias = f32(f32(1.0f - c) * target);
for (size_t i = 0; i < count; ++i) {
    gain = fmaf(c, gain, bias);
    output[i] = f32(f32(input[i] * gain) * post_gain);
}
state->gain = gain;
```

For example, using synthetic coefficient 0.75, target 0.5 and saved gain 1 gives gains 0.875 and 0.78125 on the first two samples. With post-gain 1.0 and input [0.25, −0.25], the outputs are [0.21875, −0.1953125]; the carried gain is 0.78125, not the last output sample. This checks operation order only.

## Literal evidence

The half-open file ranges below document 56 data bytes. The last row is only the first two words of the registry entry; adjacent fields are not classified here.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x0ed30c,0x0ed310)` | Table pointer read by the constructor. |
| `[0x0ed684,0x0ed690)` | 0.001, 0.05 and ln(10), read by the configurator. |
| `[0x0ed8fc,0x0ed910)` | Zero, peak epsilon, 20/ln(10), 0.05 and ln(10), read by the core. |
| `[0x206b40,0x206b4c)` | Three odd method pointers. |
| `[0x206ef0,0x206ef8)` | Method-table pointer and ID. |

**Reproduce:** `python3 -B analysis/verify_xip_call_drc_gain.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_call_drc_gain.py) verifies the pinned stock image, static branches, data and local arithmetic without running firmware or audio hardware.
