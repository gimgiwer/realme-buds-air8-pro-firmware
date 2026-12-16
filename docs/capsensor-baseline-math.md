# Capacitive gesture baseline arithmetic

English | [Русский](capsensor-baseline-math.ru.md) · [Capacitive sensing](capsensor.md) · [Flash defaults](capsensor-state-init.md) · [RAM initializers](init-peripheral-tail.md)

The normal gesture pass calls a three-slot baseline updater at `0x0c10d034` in 1.1.0.90. This report reconstructs the updater for ordinary finite inputs. It does not cover the separate wear classifier or infer a physical gesture from the sign of a reading.

## Caller and stored values

The worker at `0x0c10dcac` advances each of three 64-bit visit counters once per pass at `0x0c10dcc8..0x0c10dcdc`. It then uses the three slot selectors stocked as [6, 3, 2] at `0x20102f64`. At `0x0c10dd5a..0x0c10dd98` it negates the selected value before calling the updater and subtracts the returned baseline from that same negated input. The updater does not itself produce a gesture code.

| State or operand | Address or half-open file range | Initial value or role |
| --- | --- | --- |
| Per-slot reseed flags and counts | `0x200cd9bc`, `0x20102980` | u8 flags initially [1, 0, 0]; signed 32-bit counts used for the seed and warm-up decisions. |
| Baselines, visits, saved visits | `0x201029b4`, `0x20102db0`, `0x20102b18` | float32 baseline and low-word timestamp per slot. The live visit counter increments with carry; elapsed arithmetic reads only its low word. |
| Small-decrease weights | `0x200cd9c0`, `0x200cd9c4` | float32 for old (about 0.99) and new (about 0.01), read from working RAM. |
| Rise weights | `0x0f51b4..0x0f51bc` | Two flash float32 words, `0x3ecccccd` (0.4f new) and `0x3f19999a` (0.6f old). Exact loads at `0x0c10d130` and `0x0c10d134`. This is the one new byte-map span. |
| Decrease threshold and elapsed limit | `0x2074d4`, `0x2074ec` | Signed word −3,500 used by magnitude; unsigned halfword 20,000. |
| Elapsed scale | `0x200cd9b6` | u16 initialized to 25; normal thread setup also supplies 25 at `0x0c10b76e`. |

## C-like reconstruction

The names below are descriptive, not recovered source names. `as_i32` reinterprets a 32-bit word as signed; the preceding subtraction and multiplication keep their low 32 bits. `fmaf` preserves the multiply-accumulate instruction's single rounding; the other product is formed separately.

```c
float update_baseline(int32_t sample, unsigned i) {
    float x = (float)sample;
    bool seed = reseed[i] != 0;
    if (seed)
        reseed[i] = 0;
    if (seed || count[i] == 0) {
        baseline[i] = x;
        count[i] = 1;
        return x;
    }

    float old = baseline[i];
    if (count[i] <= 7) {
        baseline[i] = fmaf(old, 0.875f, x * 0.125f);
        ++count[i];
        return baseline[i];
    }

    uint32_t now = (uint32_t)visits[i];
    if (x < old && (double)fabsf(x - old) < fabs((double)negative_threshold)) {
        baseline[i] = fmaf(old, old_weight, x * new_weight);
    } else if (x > old) {
        baseline[i] = fmaf(old, 0.6f, x * 0.4f);
    } else {
        int32_t elapsed = as_i32((now - stamp[i]) * (uint32_t)elapsed_scale);
        if (elapsed < (int32_t)elapsed_limit)
            return old;
        baseline[i] = x;
        stamp[i] = now;
        count[i] = 8;
        return x;
    }
    stamp[i] = now;
    return baseline[i];
}
```

## Branch witnesses and limits

- **Seed and warm-up.** `0x0c10d03c..0x0c10d07a` tests the reseed flag and the count. The seed clears any nonzero flag and sets the count to 1 without saving a visit snapshot. Counts 1 through 7 take `0x0c10d07c..0x0c10d098`, which increments the count and applies a fixed one-eighth weight to the input. This is not an arithmetic mean of eight samples.
- **Small decreases.** `0x0c10d0b4..0x0c10d0fa` tests the input against the baseline. For a strict decrease it widens the float32 magnitude and converts the signed threshold through veneers to Main RAM2 helpers `0x002bba1c` and `0x002bb9f8`. It clears the sign of the latter and calls the strict binary64 less-than helper at `0x002bbfb0` via `0x0c1b5820`. Thus a magnitude exactly 3,500 does **not** enter the slow filter. The accepted branch at `0x0c10d100..0x0c10d120` uses the working RAM weights and saves the low visit word.
- **Rises.** `0x0c10d126..0x0c10d154` takes the separate flash-weighted branch only for a strict rise, then saves the low visit word. Neither weighted mature branch writes the count.
- **Elapsed fallback.** The remaining path at `0x0c10d15a..0x0c10d18c` preserves the baseline when the signed scaled difference is below 20,000. Equality or greater replaces it with the input, saves the low visit word, and sets the count to 8. At scale 25, a difference of 800 visits meets that bound when the arithmetic does not wrap. A visit belongs to this worker; it is not a millisecond or a measured wall-clock interval.

Reproduce with `python3 -B analysis/verify_capsensor_baseline_math.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_capsensor_baseline_math.py) verifies the sample digest, data and static instruction anchors without executing firmware.
