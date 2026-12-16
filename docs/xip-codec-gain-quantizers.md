# Main XIP: shared gain factor and three numeric output forms

[Русский](xip-codec-gain-quantizers.ru.md) · [dB-step conversion](xip-playback-db-linear-gain.md) · [Separate playback headroom](xip-playback-dc-compensation.md) · [Software gain route](xip-playback-software-gain-route.md)

Three ordinary codec paths in stock 1.1.0.90 use the same local factor in different ways. Capture divides by it before a signed Q12 conversion. The DAC2 path multiplies by it before a signed Q14 conversion. The main playback wrapper multiplies by it too, but hands off a float. These formats describe gain coefficients, not PCM sample precision or acoustic output.

## One shared factor, two different operations

The setup at `0x0c09de56..0x0c09de60` writes binary32 1.0 to `0x200d8cd8`. Call this factor R. It is not the independent playback headroom H at `0x200d8d04`, which is staged by the [DC-offset/headroom path](xip-playback-dc-compensation.md). A unity store on the observed setup path does not establish a nonunity stock value or predict the total gain.

| Ordinary path | Float arithmetic before conversion or handoff | Numeric result |
| --- | --- | --- |
| Capture `0x0c09c514` | `0x0c09c57c` divides the converted base gain B by R. | `0x0c09c580..0x0c09c588`: signed Q12, then 20-bit signed saturation. |
| DAC2 `0x0c09c654` | `0x0c09c6e8/0x0c09c6ec` multiply B first by H and then by R. | `0x0c09c6f0..0x0c09c6f8`: signed Q14, then 20-bit signed saturation. |
| Main playback `0x0c09c728` | `0x0c09c76a/0x0c09c770` multiply B by the same factors in the same order. | The wrapper at `0x0c09c77c` hands the float to the installed callback, without Q14 conversion here. |

The fixed conversions truncate toward zero after scaling by 2¹² or 2¹⁴. Both clamp the **signed integer** to [−524,288, 524,287], not to a shared floating-point interval. For instance, unity becomes 4,096 in Q12 and 16,384 in Q14. A separate setup site at `0x0c09e00c..0x0c09e024` computes Q14 directly from H × R, without the dB-step conversion.

## The +50 argument cap is shared by all three paths

On the ordinary unmuted paths, a signed step below −98 selects base gain zero and step 0 selects unity. Other steps enter the existing [greedy dB helper](xip-playback-db-linear-gain.md), but **all three wrappers first limit the signed positive argument to 50**. The checks are at `0x0c09c564` and `0x0c09c620` for the two capture branches, `0x0c09c6c8` for DAC2, and `0x0c09c74a` for main playback. This is a cap on the argument to the conversion, not the normal volume table's range, an electrical limit or a sound level.

On the indexed capture branch, `0x0c09c5a2..0x0c09c5b2` adds the local stored byte to the low request byte and sign-extends the resulting low eight bits before comparing. The other capture branch uses the signed request directly. DAC2 and main playback perform signed comparisons on the incoming step, independently of caching a low-byte copy. The main wrapper's separate mute flag bypasses both multipliers and supplies +0.0 to the callback if present.

```c
// B is the ordinary base gain after signed dB-step selection.
capture = sat_signed20(trunc(f32(B / R) * 4096));
p = f32(f32(B * H) * R);
dac2 = sat_signed20(trunc(p * 16384));
main_callback_value = p;
```

As a synthetic comparison, a −20 step gives B ≈ 0.1. With R=1 and H=0.75 the capture coefficient is 409, DAC2 is 1,228 and the main callback receives approximately 0.075. Changing only R to a **synthetic** 0.5 raises capture to 819 and lowers DAC2 to 614 (main callback approximately 0.0375). This shows how the shared factor changes the two routes in opposite directions; it is not evidence that the slot takes 0.5 in the stock device.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x084638,0x084654)` | Capture state pointers, shared-factor pointer, zero and 50.0 literals. |
| `[0x08470c,0x084714)` | DAC2 request-cache and mute-byte pointers. |
| `[0x084718,0x084728)` | DAC2 50.0, headroom and shared-factor pointers, and zero. |
| `[0x08479c,0x0847a0)` | Main playback's 50.0 literal. |
| `[0x08612c,0x086130)` | Shared-factor pointer used by the setup store and initial Q14 product. |
| `[0x086154,0x086158)` | Headroom pointer used by that initial product. |

These ranges add 64 typed data bytes. Existing gain-table and callback literals are not counted again, and the walk needs no new code roots. Run `python3 -B analysis/verify_xip_codec_gain_quantizers.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_codec_gain_quantizers.py) tests the static reads, arithmetic and synthetic values without running firmware or programming any device controls.
