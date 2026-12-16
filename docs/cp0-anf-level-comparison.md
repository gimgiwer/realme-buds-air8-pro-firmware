# CP0 ANF: paired RMS and mean comparison

English | [Русский](cp0-anf-level-comparison.ru.md) · [Upstream level and tracker updates](cp0-anf-dual-level-adaptation.md)

Stock **1.1.0.90** slot 0 computes two RMS values and two arithmetic means after updating the local level factors and companion trackers. A crossover on the **mean of the level factors** selects the comparison; neither RMS value is used to choose the branch. This is checked finite local DSP arithmetic, with no assigned physical units, runtime mode or parameter default.

See also: [CP0 consecutive decisions and level resets](cp0-anf-decision-streaks.md).

## Selection and state write

In the reached ANF worker, `0x00204e9e` reads factor **F** from the parameter base at +`0x1c`. At `0x00204fce`, let **Z0/Z1** be the two current companion observations in s11/s7 and **T0/T1** their latest tracker values in s10/s12 (context +`0x28`/+`0x2c`). The separate observations **X0/X1** are in s15/s6; the latest level factors **G0/G1** are in s14/s9 (context +`0x48`/+`0x4c`). “Latest” means updated when the preceding branch updates the state, otherwise retained.

The worker seeds the two square sums with the stored positive zero, then uses two fused multiply-adds in each sum. It rounds the half-scale separately before calling the square-root helper at `0x002081d8`. The two means use addition of that same positive zero to the first operand, then addition of the second, then a separately rounded half-scale. The crossover is the exact stored binary32 word **`0x3eb5aa1a`** (approximately 0.3548134).

```text
rms(a,b)  = sqrt32(b32(0.5 * fma32(b,b,fma32(a,a,+0))))
mean(a,b) = b32(0.5 * b32(b32(a + (+0)) + b))

rZ = rms(Z0,Z1)
rT = rms(T0,T1)
mX = mean(X0,X1)
mG = mean(G0,G1)
if mG > crossover:
    decision = (rZ > b32(F * rT))
else:
    decision = (mX > b32(F * mG))
C[+0x14] = 1 if decision else 0
C[+0x10] = 0
```

Here `b32` rounds one operation to binary32, `fma32` rounds its combined operation once, and `sqrt32` is binary32 square root for the finite nonnegative inputs in these examples. Equality to the crossover takes the mean comparison. Equality inside either selected comparison writes 0. The value in C+`0x14` is this local decision before the subsequent branch; the zero at C+`0x10` is a distinct write.

| Stock witness | Local evidence |
| --- | --- |
| `0x00204fce..0x0020500e` | Zero seed, paired square sums, half-scale inputs to two calls, and separate pair additions. |
| `0x00205012..0x00205034` | Rounded means and factor products, then an `ITE GT` selecting one comparison. |
| `0x00205038..0x0020504c` | Strict comparison result, two stores, then the branch consuming the local decision. |

For example, use finite synthetic **Z=(2,0), T=(1,1), X=(0.125,0.25), F=1**. With both G lanes equal to the exact crossover, the mean is exactly that word: the mean comparison is selected and **0.1875 > mG** is false. Changing only G to **(0.5,0.5)** selects the RMS comparison, so **sqrt(2) > 1** is true even though the mean comparison would still be false. The binary32 RMS words in both cases are **`0x3fb504f3`** and **`0x3f800000`**. Equality within the selected comparison also returns 0: for the mean arm set X=G at the crossover, or for the RMS arm set Z=T with G still (0.5,0.5). These are host computations, not executed firmware.

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x021fa4,0x021fac)` | Positive-zero seed (`0x00000000`) and crossover (`0x3eb5aa1a`), directly read at `0x00204fce` and `0x00205016`. |

This adds **8 typed bytes** without changing the existing code walk. The [read-only checker](../analysis/verify_cp0_anf_level_comparison.py) pins the stock image and witnesses the two paths and finite host examples.

```sh
python3 analysis/verify_cp0_anf_level_comparison.py unpacked.bin
```
