# CP slot 6: from neighborhood fill to gain on the same spectrum

English | [Русский](cp6-spectral-fill-gain-join.ru.md) · [Neighborhood fill](cp6-spectral-neighborhood-fill.md) · [Spectral gain](cp6-spectral-scale-reconstruction.md) · [RAM2 power core](ram2-base10-power-core.md)

The CP6 neighborhood fill and the following spectral gain in stock **1.1.0.90** operate on the **same buffer**. The first can replace selected bins; the second multiplies the resulting words over an independently counted prefix. This is a local handoff under the checked ordinary branch, not the reconstruction of an entire decoded block.

See also: [LLAC: the RAM2 power wrapper](ram2-cp6-power-wrapper.md).

## One pointer, separate counts

At `0x00200f40..0x00200f42` the caller passes r8 in r1 to `0x00206b0c`. The fill worker saves r8 at `0x00206b0e`, keeps the spectrum from r1 in r5, stores through that pointer at `0x00206bdc`, then restores the caller's r8 at `0x00206be6`. The next call at `0x00200f4c..0x00200f4e` passes the same r8 in r0 to `0x00206c04`. There is no intervening copy. The separate branch at `0x00200f1e` can skip the fill and go directly to the gain setup at `0x00200f46`; this does not change the order when both calls run.

Let F be the count passed to the first worker in r3 and S the count loaded into r1 from context +`0x4c` at `0x00200f4a`. The code supplies them separately; this note does not require them to be equal. The fill has its own bounds and does not change unselected words. The gain worker forms the exponent from the rounded signed sum of its two scalar inputs divided by 28. It calls the float power helper at `0x00206c20` before using `S >> 2` at `0x00206c24`. For the checked nonnegative S, this multiplies exactly the first **4 × floor(S/4)** words, one rounded multiply per word. It does not process a remainder of one to three words. Nothing about the input source or the reason for bypassing the first call is inferred.

```text
if the fill call is taken:
    X[0:F] = neighborhood_fill(X[0:F], selector, state, q)
E = RN32(RN32(s32(a + b)) / 28)
G = positive_base_power_f32(10, E)
for i in 0 .. 4*floor(S/4)-1:
    X[i] = RN32(X[i] * G)
```

For the fixture, the power core's direct exponent branches suffice: zero selects one at `0x002ba45c`, +1 returns the base at `0x002ba4b8`, −1 divides one by it at `0x002ba4d6`, and +2 squares it at `0x002ba522`. This does not substitute a host libm approximation for the general stock power branch.

## Three finite controls

Start with otherwise zero spectra, with negative zero at every seventh bin beginning at index 0. The nonzero assignments and the separate (a,b) and (selector,state,q) inputs are all synthetic:

| Buffer length | F / S | Nonzero index:value | (a,b) | (selector,state,q) |
| ---: | --- | --- | --- | --- |
| 220 | 220 / 219 | 9:0.75; 215:−0.5 | (−20,−8) | (49,0,1) |
| 240 | 240 / 237 | 22:−0.875; 233:0.5 | (16,12) | (50,−123,9) |
| 240 | 220 / 240 | 12:0.25; 219:0.125; 224:−0.375; 239:0.25 | (67,−11) | (49,10499,7) |

| F / S | Rounded gain | Filled bin count | Scaled prefix | Changed words if reversed / remainder scaled / fill skipped |
| --- | --- | ---: | ---: | ---: |
| 220 / 219 | `0x3dcccccd` | 208 | 216 | 205 / 2 / 208 |
| 240 / 237 | `0x41200000` | 218 | 236 | 214 / 1 / 218 |
| 220 / 240 | `0x42c80000` | 209 | 240 | 209 / 0 / 209 |

In the first case, bin 6 is newly filled with `0xbe600000` and becomes `0xbcb33333` after gain. Newly filled bin 217 keeps `0x3e600000`, because it is after the scaled prefix even though it lies within S. Conversely, in the third case bin 239 lies beyond F, but its original `0x3e800000` becomes `0x41c80000` after gain. These examples explain the two extents without assuming any native argument values.

The [checker](../analysis/verify_cp6_spectral_fill_gain_join.py) pins the stock image and witnesses the pointer handoff, gain operations and three full-array fingerprints. It uses only these finite host inputs; no new roots, annotated data, device use or firmware execution.

```sh
python3 -B analysis/verify_cp6_spectral_fill_gain_join.py unpacked.bin
```
