# CP0 ANF: two level factors and separate trackers

English | [Русский](cp0-anf-dual-level-adaptation.ru.md) · [ANF statistics and divergence path](cp0-spectral-normalization.md) · [Separate beamformer phase vector](cp0-beamformer-phase-vector.md)

Stock **1.1.0.90** slot 0 updates two local level factors with the same three-branch rule. Each has a separate counter. They are distinct from the two companion trackers and from the 160-bin beamformer phase-vector instance. The observations below concern the reached finite arithmetic, not physical levels, measured timing or which settings were active.

See also: [CP0 threshold between two level comparisons](cp0-anf-level-comparison.md).

## Paired level updates

The ordinary voice call at `0x002057a2` enters the ANF worker at `0x00204b2c`. In the checked update path let **C** be its context, **G** the old level factor, and **x** the already-computed local observation for that lane. Lane 0 uses C+`0x48` with a counter at C+`0x20`; lane 1 uses C+`0x4c` with its counter at C+`0x24`. The two lanes use the same local gate multiplier **K** and counter limit **L**, read from their parameter base at +`0x24` and +`0x28` by `0x00204e9a` and `0x00204ea2`. This does not assign physical units or default values to K or L.

For finite values, an observation strictly below G selects the faster blend. Otherwise, an observation strictly below the separately rounded product K×G selects the slower blend. Both blends clear that lane's counter; they are not additions of a fixed step. At or above both bounds the counter increments first. Only **new count > L** permits the additive rise, capped at 1. The count and its comparison are unsigned 32-bit. The equality tests and the counter compare are separate branches.

```text
if x < G:
    G = fma32(G, 0.75, b32(0.25*x))
    count = 0
else if x < b32(K*G):
    G = fma32(G, 0.875, b32(0.125*x))
    count = 0
else:
    count += 1
    if count > L:
        G = min(1.0, b32(G + step))
```

Here `b32` rounds to binary32, `fma32` rounds its combined multiply/add once, and **step** is stored binary32 `0x3c83126f` (about 0.016). The rise is not the .125 blend, and the rising branch does not clear the counter. Counts are visits to the reached branch, not milliseconds.

| Lane | Two observation comparisons and blend | Delayed rise and state write |
| --- | --- | --- |
| 0, C+`0x48` | `0x00204f4e..0x00204f6a`, `0x0020517c..0x00205194`, `0x00205252..0x0020525e` | `0x00204f6e..0x00204f76` → `0x00205298..0x002052ba` |
| 1, C+`0x4c` | `0x00204fa2..0x00204fca`, `0x00205206..0x00205220` | `0x00205222..0x00205250` |

For finite synthetic examples: **x=0.25**, old **G=0.75** chooses the faster blend and gives **`0x3f200000`** with zero count; **x=0.75**, old **G=0.5**, **K=2** chooses the slower blend and gives **`0x3f080000`**, also with zero count. With **G=0.5**, **K=2**, **x=1** and **L=3**, an old count of 2 produces count 3 with held word **`0x3f000000`**. The next qualifying visit gives count 4 and word **`0x3f041893`**. This demonstrates that equality at K×G and equality to the count limit are not smoothing updates.

## Companion tracking is not the same blend

The separate C+`0x28` and C+`0x2c` tracker words use different local observations. If that observation **z** falls strictly below its old tracker word, the update is **fma32(old, 0.9f, b32(z × 0.1f))** using the stored binary32 literal pair. The two fixed-weight paths are `0x00205154..0x00205168` and `0x00204f8a..0x00204f9e`. For example, old 0.875 and z=0.5 give **`0x3f566666`** in a host computation.

On the other side of that comparison the tracker can still update with a different retention loaded at `0x00204e96`. This happens only when z is strictly below a separate local bound: the scaled state +`0x30` value for the first tracker, or the scaled current +`0x34` value for the second (`0x00204f24..0x00204f4a` and `0x002051a8..0x002051cc`). The 0.1/0.9 pair is therefore not a description of every visit, and the tracker values do not take the place of the two level factors.

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x021f9c,0x021fa4)` | Separate 0.1 and 0.9 operands for the C+`0x2c` falling tracker branch. |
| `[0x022400,0x02240c)` | The same two operands for C+`0x28`, followed by the shared 0.016 rise. |

These two spans add **20 typed bytes**. The adjacent scalars and parameter contents are not promoted here, and all checked code was already in the static walk. The [read-only checker](../analysis/verify_cp0_anf_dual_level_adaptation.py) pins the stock image and witnesses the comparisons, independent counts and finite examples.

```sh
python3 analysis/verify_cp0_anf_dual_level_adaptation.py unpacked.bin
```
