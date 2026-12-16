# CP0 Voice Setup: Scalar Gain and Threshold Maps

English | [Русский](cp0-voice-setup-scalar-maps.ru.md) · [Ratio consumer](cp0-ratio-smoothing.md) · [Beamformer taper](cp0-beamformer-control-taper.md)

Stock unpacked **1.1.0.90**, ordinary slot-0 local audio setup. The post-filter uses one power helper to initialize eight scalars; the beamformer uses separate log and exp helpers for two related expressions. These are compiled operations. No stock parameter values, physical units, active preset or on-device behavior are inferred here.

See also: [CP0 postfilter: reference magnitudes and band inputs](cp0-postfilter-reference-band-input.md).

## Post-filter: cap and numerator are separate

The parent loads the workspace previously saved at parent +`0xf0`, sets the source pointer to parent +`0x6c`, and tail-branches at `0x00207220` to `0x002068bc`. The latter copies `0x6c` bytes to the private record pointed to by C+`0x64`; call that record **P**. It then processes four paired iterations `0x002068da..0x00206916`. Both reads use the same old index even though the count increments before the second load.

For each j, P+`0x1c` + 4j becomes a cap at C+`0x44` + 4j; P+`0x2c` + 4j becomes a numerator at C+`0x54` + 4j. Each path divides by **20** in binary32 before calling `0x002081d4` → `0x002ba0ec` with base **10**. The first store increments its pointer, so the second store's machine offset of `0x0c` is relative to the **next** cap, not the current one. The cap and numerator roles follow from all four read pairs in `0x00206b18..0x00206c48`: the latter group is divided by the corresponding state plus epsilon before being limited by the former. See the [ratio consumer](cp0-ratio-smoothing.md) for the state and branch ordering.

```c
for (unsigned j = 0; j < 4; ++j) {
    C.f32[0x44 + 4*j] = pow_helper(10, b32(P.f32[0x1c + 4*j] / 20));
    C.f32[0x54 + 4*j] = pow_helper(10, b32(P.f32[0x2c + 4*j] / 20));
}
interpolate(P + 4, u32(C + 0x00), C, ptr(C + 0x2c));
```

This last setup call at `0x00206922` takes its vector directly from the copied P+`0x04` and writes through C+`0x2c`. It does **not** interpolate either newly mapped group. [The later per-frame call](cp0-band-gain-interpolation.md) uses the same `0x002065d8` helper with a different input vector and a different destination, C+`0x28`.

## Beamformer: log, multiply, divide, exp

The linked setter calls `0x00204418` at `0x00205708`. It copies a `0x1c`-byte record through context B+`0x04`. The first path reads x from original source +`0x0c`; the second reads the same offset in the saved copy. Both call `0x002081d0` → `0x002ba83c` for log(10), round the product with x, round the division, then call `0x002081cc` → `0x002b9e60` for exp. The first result is stored at B+`0x18` after division by **20**. The second uses divisor **10** and multiplies the exp result by **65536** before storage at B+`0x1c`; the existing [literal](cp0-voice-filter-literals.md) is `0x47800000` at file `[0x021618,0x02161c)`.

```c
B.f32[0x18] = exp_helper(b32(b32(log_helper(10) * source_x) / 20));
B.f32[0x1c] = b32(65536 * exp_helper(b32(b32(log_helper(10) * saved_x) / 10)));
```

B+`0x1c` is actually loaded by the control worker at `0x00204512`. On the finite branch that reaches `0x0020466c`, it compares this threshold with the selected accumulated power and asserts the local decision only when the power **exceeds** the threshold; equality does not assert it. This establishes that word's role, not the physical units or a downstream purpose for B+`0x18`.

## Synthetic binary32 checks

**b32** rounds one operation to nearest binary32, ties to even. Post-filter examples below use only the directly witnessed power helper cases for exponents **-1, 0, 1, 2** ([same helper](cp6-spectral-scale-reconstruction.md) in another audio path). Beamformer examples use the existing [RAM2 log/exp reconstruction](ram2-pcm-log-exp.md) for finite inputs, not an execution of firmware or a general emulation. Log(10) in that model is `0x40135d8e`. In particular, math gives 10² as 100, but the staged model gives the next binary32 word at x=20 before scaling; replacing those steps with a direct mathematical power is not bit-exact.

| Host case | Synthetic input | Checked binary32 output words |
| --- | --- | --- |
| Post-filter cap bank | [-20, 0, 20, 40] | `0x3dcccccd 0x3f800000 0x41200000 0x42c80000` |
| Post-filter numerator bank | [40, 20, 0, -20] | `0x42c80000 0x41200000 0x3f800000 0x3dcccccd` |
| Beamformer B+`0x18` / unscaled second exp / B+`0x1c` | x=20 | `0x41200000 0x42c80001 0x4ac80001` |
| Beamformer B+`0x18` / unscaled second exp / B+`0x1c` | x=-20 | `0x3dcccccc 0x3c23d70a 0x4423d70a` |

No new file spans or code roots are claimed. Run the [read-only verifier](../analysis/verify_cp0_voice_setup_scalar_maps.py):

```sh
python3 analysis/verify_cp0_voice_setup_scalar_maps.py unpacked.bin
```
