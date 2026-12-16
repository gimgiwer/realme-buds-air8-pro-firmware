# Sensor Tonly local score: exact nearest-reference boundaries

English | [Русский](sensor-tonly-nearest-reference.ru.md) · [Local feature producer](sensor-callbacks.md#from-the-transfer-function-to-a-mode-recommendation) · [Base-10 approximation](sensor-base10-approximations.md)

The local chooser labeled Tonly in stock **1.1.0.90** compares a calibrated binary32 feature with four stored reference values. The boundaries are not exactly the decimal midpoints suggested by the printed values. The four results below are **internal candidate numbers before any later override or handoff**, not user-selectable modes or evidence of an actual change on the earbuds.

See also: [Tonly score: complex division and logarithmic averaging](sensor-tonly-ratio-aggregation.md).

## Calibrate, subtract, then choose

The routine at `0x00549e84` loads the previously described feature at `0x00549e90` through the getter `0x004c6624`. Its calibration input is the binary32 field at `B+0x2c`, where the local literal gives `B=0x20306a18`. The finite positive calibration route multiplies by the literal 1/512, calls the [log-like function](sensor-base10-approximations.md) at `0x00549ea4`, multiplies by 20 and then subtracts the result from the uncalibrated feature at `0x00549ec0`. These are separate binary32 operations. Here `R` denotes one round-to-nearest-even binary32 round:

```text
scale = R(calibration * (1/512))
term = R(20 * log_like(scale))
score = R(feature - term)
winner, best = 1, binary32(100)
for i in 1..4:
    distance = abs(R(score - reference[i]))
    if distance < best:
        winner, best = i, distance
```

The absolute-value sequence at `0x00549ec8..0x00549ed6` conditionally negates a negative difference. The comparison at `0x00549eda..0x00549ee6` replaces the candidate only on a strictly smaller distance. On equal distance the prior candidate remains; the 100 constant also remains the limit until an actual improvement. In the improvement arm the same 100 scales the diagnostic display before truncation at `0x00549efc..0x00549f06`, but it is the unscaled binary32 distance that becomes the next best value.

| Candidate | Exact reference word | Approximate displayed-scale value | Source |
|---:|---|---:|---|
| 1 | `0xc154cccd` | −13.3 | Separate literal read at `0x00549eb8` |
| 2 | `0xc141999a` | −12.1 | Array index 1 |
| 3 | `0xc12ccccd` | −10.8 | Array index 2 |
| 4 | `0xc11e6666` | −9.9 | Array index 3 |

The sequential array load is `0x00549ef6`. The matching first array word at `0x1e5d34` is not read by this loop: candidate 1 starts with the local literal, and the post-increment check skips the loads once all four candidates are done. The decimal labels above are a convenient display, not a basis for exact comparisons.

## Adjacent binary32 scores on each side

Each exact midpoint falls strictly between two adjacent binary32 scores. The four reference words have the same float exponent, and each adjacent pair has an odd sum of its integer significands. The midpoint is therefore halfway between neighboring representable values. Around each pair, the two differences from the references are themselves exact in binary32, so **no representable score at that handoff ties the two neighboring references**.

| Candidate change | More-negative neighboring score → candidate | Less-negative neighboring score → candidate |
|---|---|---|
| 1 to 2 | `0xc14b3334` → 1 | `0xc14b3333` → 2 |
| 2 to 3 | `0xc1373334` → 2 | `0xc1373333` → 3 |
| 3 to 4 | `0xc125999a` → 3 | `0xc1259999` → 4 |

The code's strict comparison remains important for the initial radius. In an artificial check well outside the reference range, score `0x42b43332` still gives candidate 4 (nearest rounded distance `0x42c7ffff`). Its immediately higher binary32 neighbor `0x42b43333` rounds that distance to exactly `0x42c80000` (100). No candidate improves on the limit, so the initialized candidate 1 remains. This is a finite arithmetic check, not an observed outlier from the device.

The approximation also matters around a boundary. For synthetic calibration input 512, the normalized calibration is exactly 1, yet the approximate log is not zero. After multiplying by 20, its term is `0xb770d2f2`. Subtracting that term from synthetic feature `0xc14b3334` gives score `0xc14b3325`: the same closest-reference test switches from candidate 1 on the uncalibrated feature to candidate 2 on the calibrated score. An exact mathematical log₁₀ of 1 would not make that shift.

## Checked file spans

These 28 bytes are newly typed: context pointer `[0x1d2e34,0x1d2e38)`; local calibration scale, distance limit and first reference `[0x1d2e38,0x1d2e44)`; two directly loaded improvement-display pointers `[0x1d2e44,0x1d2e4c)`; and the reference-array pointer `[0x1d2e4c,0x1d2e50)`. No new code roots are claimed. No state outside the local chooser is analyzed here.

The [offline checker](../analysis/verify_sensor_tonly_nearest_reference.py) verifies the pinned image and direct load/arithmetic/branch witnesses, then checks the exact finite fixtures without executing firmware.
