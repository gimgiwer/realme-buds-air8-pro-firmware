# Sensor biquad: generated section at the Nyquist boundary

[Русская версия](sensor-biquad-nyquist-fallback.ru.md)

In sensor firmware 1.1.0.90, a generated biquad row at or above half the sample rate does **not** disappear from the cascade. The shared constructor gives it coefficients with an algebraic unity transfer, retains the state slot and runs the normal section arithmetic. This is a local default, not a claim that a shipped preset triggers it or that another EQ implementation uses the same rule.

## Exact selection rule

The [shared initializer](sensor-biquad-design.md) takes a 12-byte preset header and then 24-byte section rows. It gets the section count from the third header word at `0x0054ab12` and uses the low type byte at `0x0054ac3c`. Type 1 takes the already traced [raw-coefficient path](sensor0-numeric-math.md): it loads the five row floats at `0x0054abdc/0x0054abe0`, without treating the first float as a frequency.

For a generated row with a finite ordinary frequency, `0x0054ac44..0x0054ac60` compares binary32 `f+f` with the sample rate converted to binary32. Below the boundary, `0x0054ac62..0x0054ac74` truncates the frequency toward zero for the argument but preserves the original type in `r3`. At equality or above, the taken branch can call the diagnostic at `0x0054ac9a`, then always substitutes type 0 at `0x0054acb8`. Both versions reach `0x0054b3bc` via the call at `0x0054acba`; skipping the optional log does not skip the fallback. The comparison occurs **before** conversion to integer.

| Example at 16,000 Hz | Argument frequency | Designer type |
|---|---:|---:|
| Row type 3, 7,999.75 Hz | 7,999 | 3 |
| Row type 3, 8,000 Hz | 8,000 | 0 |
| Row type 3, 8,000.25 Hz | 8,000 | 0 |
| Type 1 | Not interpreted as Hz | Raw route, no call here |

The text at `0x20305990` says to ignore the band. The actual operation is neither a clamp to half rate nor a deletion of the row.

## Coefficients and the retained stage

The unsigned selector at `0x0054b3c2..0x0054b3c8` sends type 0 to `0x0054b460`. This branch writes exact binary32 1 (`0x3f800000`) for `a1,a2,b0,b1,b2`. The store at `0x0054b9c0` supplies the second denominator term. The initializer clears four persistent state words at `0x0054abf6..0x0054abfe` and copies the runtime row in the order `b0,b1,b2,-a1,-a2` at `0x0054ac06..0x0054ac32`. The normal 24-byte source, 20-byte coefficient and 16-byte state strides are unchanged.

```c
// Local real-arithmetic model; not a claim about FMA order.
row = {1, 1, 1, -1, -1};
y[n] = x[n] + x[n-1] + x[n-2] - y[n-1] - y[n-2];
H(z) = (1 + z^-1 + z^-2) / (1 + z^-1 + z^-2);
```

With matching cold input/output histories, the recurrence gives `y[n]=x[n]` in exact arithmetic. The float wrapper still calls `0x00541404` at `0x0054b1e6`; the core executes a multiply and fused additions and stores the histories at `0x0054154e..0x0054155a`. In particular, its second output in a four-sample one-lane block adds the current input before the most recent negative feedback at `0x00541498..0x0054149c`. For cold inputs beginning `[1.0, 0x3a83126f, ...]` (the second word is about 0.001), the replay gives second output word `0x3a831400` in nearest-even binary32. That difference shows why an algebraically neutral row is not a bit-identical copy.

This row is also distinct from the separate pre-cascade gain. The initializer reads the header float at `0x0054aad0`, multiplies by the literal approximately 0.05 loaded at `0x0054aac8`, calls `0x0054f0a4` and saves the result at context `+0x14` (`0x0054aae2`). The float path's first complete group reads and applies that gain at `0x0054b12c..0x0054b140` before the cascade. The [stock mode-4 decimator](sensor-decimator-math.md) already pins a zero field giving 1.0 there. It does not show that the half-rate fallback is used by that preset.

## Checked file spans

| Unpacked range | Bytes | Direct consumer |
|---|---:|---|
| `[0x1d3b98,0x1d3b9c)` | 4 | Binary32 `0x3d4ccccd` at `0x0054acf8`, loaded at `0x0054aac8`. |
| `[0x1e6487,0x1e64a9)` | 34 | Plain rate/frame diagnostic, pointer `0x20305927` formed at `0x0055753a/0x0055753e`. |
| `[0x1e64a9,0x1e64ce)` | 37 | Named rate/frame diagnostic, pointer `0x20305949` formed at `0x00557514/0x0055751c`. |
| `[0x1e64ce,0x1e64f0)` | 34 | Constructor name, pointer `0x2030596e` formed at `0x00557518/0x00557522`. |
| `[0x1e64f0,0x1e6531)` | 65 | Center-frequency diagnostic, pointer `0x20305990` formed at `0x0054ac8e/0x0054ac96`. |

These five ranges add 174 typed bytes: 170 of exact NUL-terminated strings and the scale word. The calls at `0x0055752c` and `0x00557548` use the wrapper diagnostics, then the wrapper reaches the shared initializer at `0x00557560`. Adjacent strings and padding are not included. The scoped walker stop at the unconditional call `0x0054acf2` reuses the [proven terminal path](sensor-event-window-power.md) through `0x0054280c`. It removes 62 incidental Thumb-candidate bytes at `[0x1d3b96,0x1d3bd4)` without adding roots or typing unrelated data.

Run the [offline verifier](../analysis/verify_sensor_biquad_nyquist_fallback.py) on the pinned unpacked image. It checks the comparison branches, coefficient writes, local float routine, precise strings and synthetic arithmetic cases without executing the firmware.
