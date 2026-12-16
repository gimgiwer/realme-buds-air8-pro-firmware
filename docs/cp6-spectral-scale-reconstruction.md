# CP slot 6: reconstructed LLAC spectral scaling

English | [Русский](cp6-spectral-scale-reconstruction.ru.md) · [Overlap and spectral shaping](cp6-post-transform-math.md)

The nominal call at `0x00200f4e` reaches `0x00206c04`. The earlier report identified a four-word loop and an unnamed float helper. This pass reconstructs the loop and identifies the helper's ordinary positive-base operation: **raise 10 to the power `(a+b)/28`**, then multiply each processed spectral value by that gain.

See also: [LLAC local sample staging](cp6-local-sample-staging.md).

See also: [RAM2: base-ten power arithmetic in CP6 and CP0](ram2-base10-power-core.md).

## Checked C-like reconstruction

The names are descriptive, not recovered symbols. At entry, `r0` is the buffer, `r1` its count, and `r2` and `r3` are the two scalar arguments. `f32` denotes binary32 operations, `s32_bits` reinterprets a 32-bit pattern, and `asr32` is an arithmetic shift. The helper call below denotes the firmware operation, not a promise of bit-exact results from a host's `powf`.

```c
void scale_spectrum(float *p, int32_t n, int32_t a, int32_t b) {
    int32_t sum = s32_bits((uint32_t)a + (uint32_t)b);
    float e = f32(f32(sum) / 28.0f);
    float gain = positive_base_power_f32(10.0f, e);
    int32_t groups = asr32(n, 2);
    while (groups > 0) {
        float x0 = p[0], x1 = p[1], x2 = p[2], x3 = p[3];
        p[0] = f32(x0 * gain); p[1] = f32(x1 * gain);
        p[2] = f32(x2 * gain); p[3] = f32(x3 * gain);
        p += 4;
        --groups;
    }
}
```

The add and conversion at `0x00206c04..0x00206c1a` form the exponent. The group count and initial exit are at `0x00206c24..0x00206c28`. Each iteration loads all four words at `0x00206c2e..0x00206c3a`, multiplies each once at `0x00206c3e..0x00206c4a`, and writes to the same four locations at `0x00206c54..0x00206c60`. For a nonnegative `n`, only the first `4 × floor(n/4)` elements are written. There is no tail conversion or clipping in this function. The gain is evaluated before the loop count is checked.

## Why the shared helper is a power operation

Call `0x00206c20` enters the floating wrapper at `0x002ba0ec`, which calls the core `0x002ba22c`. The core's direct branches return 1 for exponent zero (`0x002ba45c`), the base or its reciprocal for exponents +1 or −1 (`0x002ba4b4..0x002ba4d6`), and the base squared for exponent +2 (`0x002ba51e..0x002ba522`). The half-exponent branch for this positive base reaches the square-root instruction at `0x002c05c4`.

For other checked finite inputs, the general path normalizes base 10 to `2³ × 1.25` and chooses the 1.5-centered logarithm branch at `0x002ba7a0`. Its two stored log terms sum to `log₂(1.5)` to within `10⁻¹²`, and the normalized numerator and denominator at `0x002ba5d8..0x002ba624` form `(1.25−1.5)/(1.25+1.5)` in binary32 arithmetic. The core combines its split logarithm with the exponent at `0x002ba352..0x002ba374`, then applies a binary exponent adjustment at `0x002ba742` and `0x002ba43e..0x002ba450`. This identifies the positive-base power operation, not an exact reproduction of the common math library or a gain calibrated in physical units.

**Reproduce:** `python3 -B analysis/verify_cp6_spectral_scale_reconstruction.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_cp6_spectral_scale_reconstruction.py) checks the digest and static operands without running the firmware. This reconstruction adds no byte-map annotations or roots.
