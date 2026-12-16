# CP0 beamformer control: the inclusive taper and weighted score

English | [Русский](cp0-beamformer-control-taper.ru.md) · [Control vote and hold](cp0-voice-filter-literals.md) · [Final output routing](cp0-beamformer-output-routing.md)

Stock **1.1.0.90** slot 0 builds a descending set of weights for the short beamformer control score. The source of the weight denominator is the **upper bin index plus one**, not the length of the interval. This score is distinct from the separate power gate and from the [alternate renderer's bin selection](cp0-beamformer-alternate-selection.md). No mapping of these bins to physical sources or evidence of a reached hardware route follows from the static setup.

## Constructor, taper and exact endpoint

The beamformer callback object initializes this control worker through `0x00205692..0x0020569c`, passing lower **L=1** and upper **H=32** to `0x0020439c`. That constructor uses `K=H+1` at `0x002043a0` and stores L, H and K at context C+`0x20`, C+`0x24` and C+`0x28`. The separate weights pointer is C+`0x14`. The linked configuration method calls the taper builder `0x00204418` at `0x00205708` for that same worker.

For this ordinary range, `0x0020448a..0x002044d4` writes exactly one weight per bin at **[1,32] inclusive**. It starts at the weights pointer shifted by 4×L and begins j at zero. The first denominator is K=33, the second is K−1=32, and the maximum written j is **31**. This branch therefore never writes the hypothetical zero endpoint at j=32. The taper loop also does not write bin 0.

```text
amp = b32(2.0 / b32(unsigned(K)))
for j in [0,H-L]:
    t = b32(b32(signed(j)) / b32(unsigned(K-1)))
    weights[L+j] = b32(b32(1.0-t) * amp)
```

Here `b32` rounds one operation to binary32. The first weight at bin 1 is **`0x3d783e10`** and the last weight at bin 32 is **`0x3af83e10`**. Bin 32 is included and has a positive weight; treating 32 as K in the amplitude factor or normalizing the index by 31 would give a different taper.

## What the weighted score measures

With selector zero, the control worker starts X, Y, cross and weight pointers at L (`0x0020454e..0x00204594`). It updates separate retained powers and the complex cross term from **X×conj(Y)**. For each bin, `0x0020461e..0x00204646` reads those new values and uses one fused operation for `P_X×P_Y+eps`, then divides its rounded cross power by that denominator. Here `eps` is the already mapped `0x0da24260`. It accumulates the ratio using the stored taper word, with one fused rounding per bin:

```text
cross_power = FMA32(Cr,Cr,b32(Ci*Ci))
ratio = b32(cross_power / FMA32(P_X,P_Y,eps))
score = FMA32(weights[i],ratio,score)
```

The score starts at stored positive zero. The two retained power sums are ordinary additions without this taper; the later comparison tests the larger power sum against a different gate (`0x00204648..0x00204684`). A nonzero selector skips recomputation and takes the saved proposal, as described in the linked control report. For a finite host check with all 32 input ratios equal to 1, the ascending fused accumulation gives **`0x3f800000`**. With only bin 32's ratio equal to 1, the result is its positive last weight. These are synthetic inputs to the score fold, not measurements.

| Stock witness | Local evidence |
| --- | --- |
| `0x00205692..0x0020569c`, `0x002043a0..0x002043a8`, `0x002043fe..0x00204402` | Constructor call, inclusive endpoints and distinct K field. |
| `0x0020448a..0x002044d4` | Separate K and K−1 conversions, index-relative ramp, inclusive limit and weight stores. |
| `0x0020456a..0x00204594`, `0x0020461e..0x00204646` | Matching worker bin range, same taper array, read of retained values and ascending fused accumulation. |

The code and scalar words above were already mapped. No new data spans or walker roots are claimed. The [read-only checker](../analysis/verify_cp0_beamformer_control_taper.py) pins the stock image and witnesses the initialization, use and finite examples.

```sh
python3 analysis/verify_cp0_beamformer_control_taper.py unpacked.bin
```
