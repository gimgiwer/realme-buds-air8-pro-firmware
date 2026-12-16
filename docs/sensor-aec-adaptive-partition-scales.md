# Sensor AEC: optional update of relative partition scales

English | [Русский](sensor-aec-adaptive-partition-scales.ru.md) · [Initial partition factors](sensor-aec-partition-weights.md) · [The shared AEC core](sensor-aec.md) · [Separate optional bin gains](sensor-aec-optional-gain.md)

The local echo canceller in stock **1.1.0.90** contains a branch that recalculates the relative scale of each adaptive partition. It does not read a stored model payload or change the output PCM directly. The inspected capture and transfer-function constructors set the relevant option byte to zero, so the recalculation described here is **not established to run in those callers**.

## A distinct option and two distinct arrays

After transforming the reference block, the tests at `0x0054d5c2..0x0054d5d0` require both option byte `A+4` and state word `A+0x50` to be nonzero. The call at `0x0054d5de` then supplies the current spectral coefficient array at `A+0x40`, the packed-word count N, the partition count P and the array at `A+0x88` to `0x0054c1c4`. The latter array holds one scale per partition, previously set up by the [constructor](sensor-aec-partition-weights.md). It is not the array of one gain per frequency bin under `A+0x48`. The latter has a different [optional gain path](sensor-aec-optional-gain.md) that uses option byte `A+5`.

The nominal, observed zero-option path illustrates the distinction: `0x0054d9ac..0x0054d9d4` loads binary32 `0x3a83126f` (about 0.001), adds it to the bin's stored reference power and divides 0.25 by the rounded sum. It writes the resulting **bin** gain into the `A+0x48` array. The earlier capture data and reference power sources are already described in the [core note](sensor-aec.md). For an artificial reference-power word 10.0, this ordinary denominator calculation gives gain word `0x3cccc78e`; it is not one of the relative partition scales below.

## Norm, additive bias, denominator

For the ordinary even N=512 layout, the norm loop at `0x0054c238..0x0054c324` seeds each partition accumulator with 1 plus the square of its first word, adds squared interior **scalar words** in increasing order and adds the square of the last word at `0x0054c212..0x0054c220`. The square root is at `0x0054c226`; the maximum across the partitions starts at 1. This sums the N packed words (including the two real endpoints once each), not N independent complex pairs and not a doubled interior-bin spectrum.

The regrouped output is an **addition**, not a minimum clamp: `0x0054c4aa..0x0054c4b0` computes 0.1 times the largest norm and the loops add it to every norm. A second sum starts at **1**, not zero, before adding those augmented values. The last phase overwrites the temporary results in `A+0x88`. With each arithmetic step rounded to binary32, the finite model is:

```text
for p in 0..P-1:
    sum2 = 1
    for j in 0..N-1:
        sum2 = R(sum2 + R(coeff[p*N+j] * coeff[p*N+j]))
    norm[p] = RN_sqrt(sum2)
bias = R(binary32(0.1) * max(1, all norm))
total = 1
for p in 0..P-1:
    q[p] = R(norm[p] + bias)
    total = R(total + q[p])
G = (P // 4) * 4
for p in 0..G-1:
    scale[p] = R(R(q[p] * binary32(0.99)) * R(1/total))
for p in G..P-1:
    scale[p] = R(R(q[p] * binary32(0.99)) / total)
```

The grouped loop `0x0054c56c..0x0054c5ce` computes the reciprocal once and uses two separate multiplies for each element. The tail at `0x0054c5d0..0x0054c60e` instead multiplies by 0.99 and then divides by the total. These are different operation orders. The seeded total also means the ideal scale sum is below 0.99, not normalized to exactly 0.99 or 1.

## One synthetic five-partition replay

For each partition, fill only packed indices 0, 1, 2 and 511 with the four synthetic entries shown; all other words are zero. The first four output factors use a separately rounded reciprocal, and the fifth uses the scalar tail divide.

| Partition | Four supplied input values | Norm word | Final scale word |
|---:|---|---|---|
| 0 | 0, 1.25, −0.25, −0.75 | `0x3fe48695` | `0x3e15f1a8` |
| 1 | −1.5, −0.5, 0, 0.75 | `0x4000ff02` | `0x3e268586` |
| 2 | 1.5, −1, −0.75, 2 | `0x403dfd4e` | `0x3e6b2678` |
| 3 | 0.75, 1.5, 1, 0.5 | `0x40100000` | `0x3e376758` |
| 4 | −1.75, 1, −1, −0.75 | `0x4024bae7` | `0x3e4eba94` |

The additive bias and denominator are `0x3e97fdd8` and `0x41613e4a`. Using direct division for partition 0 would give `0x3e15f1a7`; forcing the rounded reciprocal for partition 4 would give `0x3e4eba95`. Each difference is one unit in its last place. A separate all-zero, one-partition example gives `0x3f04c119` on this optional path, not the constructor's initial 0.8. Neither example describes a live spectral array.

## Checked file spans

The adaptive helper reads 0.1 and 0.99 at `0x0054c4aa`, `0x0054c578` and `0x0054c5d6`, from `[0x1d54b8,0x1d54c0)`. The ordinary bin-normalization epsilon at `[0x1d6be0,0x1d6be4)` is read at `0x0054d9b0`. These add **12 bytes** with no new roots.

The [offline checker](../analysis/verify_sensor_aec_adaptive_partition_scales.py) checks the direct call, loads and numerical paths against the pinned image and reproduces the finite examples without executing firmware.
