# CP0: four capped gains to a per-bin curve

English | [Русский](cp0-band-gain-interpolation.ru.md) · [Four-band measurements and caps](cp0-ratio-smoothing.md)

Stock **1.1.0.90** CP slot 0 expands four capped ratios into a per-bin binary32 gain vector. The first ramp starts one bin earlier relative to its center than the later ramps do. Its rounded endpoint can remain in the vector when the later endpoints are overwritten by the next plateau. This is static local DSP arithmetic, not evidence that an effect or particular preset ran on the earbuds.

## Inputs and bin coordinates

The call `0x00206c4c` → `0x002065d8` passes the stack vector from +`0x28` in r0, the bin count **M** in r1, context **C** in r2, and the per-bin output pointer loaded from C+`0x28` in r3. These are gains for bins, not PCM sample writes.

For the ordinary case with M greater than one, the worker takes the rate word from C+4 and forms binary32 spacing **D=rate/(2(M−1))** at `0x002065d8..0x0020660e`. From the local parameter record pointed to by C+`0x64`, it reads three center values at +`0x3c`, +`0x40`, +`0x44`, and three width values at +`0x48`, +`0x4c`, +`0x50`. Each center is divided by D, truncated to an unsigned bin index and capped at **M−1**. Each half-width is **trunc(b32(b32(width/D)×0.5))**: the multiply precedes the integer conversion, and these three half-widths do not get the same cap. The conversions and center cap sit at `0x00206614..0x0020668a`. No particular parameter values are inferred.

## The three ramps are not indexed alike

Use **c0,c1,c2** for the three center indices, **h0,h1,h2** for half-widths and **g0..g3** for the four input gains. The following is the ordinary ordered case with positive half-widths and in-bounds ranges. Indices below are inclusive and the stores happen in the listed order.

| Stage | Bin destinations | Written gain |
| --- | --- | --- |
| First plateau | `0 .. c0−h0` | g0 |
| First ramp | `c0−h0 .. c0+h0−1` | g0 to g1 across 2h0 words |
| Second plateau | `c0+h0 .. c1−h1` | g1 |
| Second ramp | `c1−h1+1 .. c1+h1` | g1 to g2 across 2h1 words |
| Third plateau | `c1+h1 .. c2−h2` | g2 |
| Third ramp | `c2−h2+1 .. c2+h2` | g2 to g3 across 2h2 words |
| Last plateau | `c2+h2 .. M−1` | g3 |

The first ramp overwrites the last word of the first plateau. The later ramps start **after** the last word of their preceding plateaus. The next nonempty plateau can overwrite each later ramp's last word; it does not overwrite the first ramp's last word. The first plateau and ramp are visible at `0x00206692..0x002066e4`, the repeated plateau/ramp at `0x002066f2..0x00206768`, and the final constant fill at `0x0020676a..0x00206782`.

For a ramp of **L=2h** words, the code computes `step = b32(b32(next − current) / (L−1))` and stores `fma32(step, j, current)` for increasing integer j from 0 to L−1. Here `b32` rounds to binary32 and `fma32` rounds the combined product and addition once. This computes each word from j, not by adding the step to the preceding output. The subtract/divide and fused store loops are at `0x002066c2..0x002066e4` and `0x00206742..0x00206764`. The branch for doubled half-width at most one stores the current gain once without that division (`0x0020678a` or `0x00206790`). No arbitrary geometry is modeled here.

## A finite host example

Use synthetic **M=17**, rate word **32000**, center values **[4000, 9000, 13000]**, widths **[4000, 4000, 4000]** and input gains **[0.2, 0.1, 0, 0.3]** rounded to binary32. The bin centers are **[4,9,13]**, with half-widths **[2,2,2]**. The first ramp writes bins **2–5**. Its last word at bin 5 is **`0x3dcccccc`**, one ULP below the input gain g1, **`0x3dcccccd`**, that the next plateau writes at bin 6. The second ramp writes bins **8–11**; its last word is temporarily **`0xb1800000`**, then the third plateau writes **`0x00000000`** at bin 11. The third ramp writes bins **12–15** and the final plateau writes bins **15–16**. These are host computations, not a reconstruction of actual preset values.

The [read-only checker](../analysis/verify_cp0_band_gain_interpolation.py) pins the stock image and witnesses the call, bin geometry, write order and exact examples. The worker was already covered by the static walk and uses an immediate half multiplier, so this pass adds no byte-index spans or roots.

```sh
python3 analysis/verify_cp0_band_gain_interpolation.py unpacked.bin
```
