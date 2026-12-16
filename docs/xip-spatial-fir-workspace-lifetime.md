# Spatial FIR: workspace sizes and lifetime

English | [Русский](xip-spatial-fir-workspace-lifetime.ru.md) · [FIR coefficient installation and block calculation](upper-ram-spatial-fir-block.md) · [Separate delay rings](xip-spatial-delay-rings.md) · [Transition clears](xip-spatial-transition-clears.md)

The local spatial FIR in **1.1.0.90** requests four distinct buffers for its first internal lane and may request a second set. These are direct local requested bytes, not a whole playback heap budget. The FIR state is separate from the delay-ring memories and the delay prefilter's four recurrence words.

## Four buffers in each set

The spatial constructor calls `0x0c0e06e8` from `0x0c0df3b6`, before passing the preset to the [delay and bank setup](xip-spatial-delay-rings.md) at `0x0c0df3c4`. Let C be the containing spatial state. The FIR helper fixes the block at 128 and allocates via the previously checked product-and-zero-fill helper `0x0c0ddf10`. The requests come in the order shown:

| Allocation | Bytes | First-lane call | First slot | Second slot |
|---|---:|---|---|---|
| 128 binary32 staging words | 512 | `0x0c0e06f4` | C+0xfc | C+0x10c |
| Descriptor | 12 | `0x0c0e0702` | C+0x100 | C+0x110 |
| 64 binary32 coefficient words | 256 | `0x0c0e0710` | C+0x108 | C+0x118 |
| 192 binary32 state words | 768 | `0x0c0e071e` | C+0x104 | C+0x114 |

The four requests total **1,548 bytes per set**. At `0x0c0e0738..0x0c0e073c`, mode C+0x70 must be **exactly 1** for the second allocation sequence at `0x0c0e0744..0x0c0e0788`. The checked one-lane setup uses one set; a mode-1 setup using both requests totals **3,096 bytes** here. Other allocations, including the containing object and the spatial ring memories, are excluded.

The calls at `0x0c0e0734` and `0x0c0e0788` invoke the [existing FIR initializer](upper-ram-spatial-fir-block.md#full-block-call-and-history) through `0x0c1b5ad0`: descriptor, tap count 64, coefficient pointer, state pointer, and stacked block size 128. At `0x0035df14..0x0035df36` that initializer stores the tap **halfword** at descriptor +0, keeps the coefficient pointer at +8, and saves the pointer returned by zero-fill at +4. It explicitly clears **191 words = 764 bytes** of the 192-word state buffer for this geometry. The allocator already zero-filled all 768 requested bytes. The arithmetic therefore needs 63 history words plus 128 new words; the extra allocated word is not a 64th history sample.

The full-block wrappers at `0x0c0e07c8..0x0c0e07d4` and `0x0c0e0824..0x0c0e082c` use the respective 512-byte staging buffer as **both** input and output to the FIR call, distinct from the descriptor's state pointer. This connects the allocations to their uses without redoing the FIR arithmetic.

## Release order is not reverse allocation order

The containing teardown calls `0x0c0e08e4` at `0x0c0df556`. The FIR cleanup releases the first set in order **staging, descriptor, state, coefficients** at `0x0c0e08e8..0x0c0e0904`. For nonzero C+0x70 it continues with the second set in the same order at `0x0c0e0910..0x0c0e092c`. Note the branch width: allocation tests exactly 1, while this free helper tests nonzero; the checked ordinary modes are 0 and 1. The FIR cleanup itself neither frees the containing state nor writes new values to those four pointer slots.

## Verification

The initializer and worker veneer words were already typed in the FIR report. This pass adds no byte spans or code roots.

```sh
python3 analysis/verify_xip_spatial_fir_workspace_lifetime.py unpacked.bin
```
