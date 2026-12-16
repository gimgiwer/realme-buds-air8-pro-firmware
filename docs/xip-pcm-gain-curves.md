# Local PCM gain curves and step state

English | [Русский](xip-pcm-gain-curves.ru.md) · [Prompt gain targets and linear mode](xip-prompt-playback-fade.md) · [Logarithm and exponential cores](cp0-complex-audio-gain.md)

The local PCM gain updater at `0x0c0e099c` in 1.1.0.90 selects five gain curves. The PCM consumer calls it before applying the resulting gain to a group of sample words. This report reconstructs four additional modes and the default branch. The mode value identifies code paths, not user-selectable options or a curve observed during a prompt.

See also: [Logarithm and exponential in PCM gain](ram2-pcm-log-exp.md).

## Conditions and arithmetic

The mode byte is at slot +`0x04`. The current gain, starting gain and latched target are at +`0x10`, +`0x14` and +`0x18`. The shared exit at `0x0c0e0a24` updates the current gain and increments the unsigned step word at +`0x0c`. The finite-step test at `0x0c0e09a4..0x0c0e09b2` precedes dispatch for modes 0–2 only. If the count at +`0x08` is zero or the signed step is at least that count, `0x0c0e09c4` copies the target into current gain and returns **without** incrementing. Modes 3 and 4 bypass this test. Any mode byte above 4 also copies the target, but goes through the incrementing exit.

| Mode and instruction entry | Checked operation |
| --- | --- |
| 1 at `0x0c0e0a5a` | Clamp each endpoint from below at float32 `0x358637bd` (about 0.000001), take each logarithm, interpolate those logs with a fused multiply-add, then take the exponential. The completion branch copies the original target, which may be zero. |
| 2 at `0x0c0e0aa2` | Form the smoothstep weight `t*t*(3-2*t)`, with fused subtraction for `3-2*t`. Use a second fused operation to interpolate the endpoints. |
| 3 at `0x0c0e0ade` | Move the current gain toward target by the stored factor at +`0x20`. Initialization and retargeting at `0x0c0e0bda` and `0x0c0e096e` compute that factor as `1/fmaf(rateArg, timeWord/1000, 1)` using binary32 operations. They use the full signed time word, not the rounded step count. |
| 4 at `0x0c0e09ce` | One multiply and four fused terms form a two-history recurrence over target and past output. The code shifts input and output histories and stores the new gain. |
| Above 4 at `0x0c0e0af6` | Copy the latched target to current gain and increment the step. This branch does not index the table. |

The two veneers at `0x0c1b6150` and `0x0c1b5880` reach Main RAM2 at `0x002ba83c` and `0x002b9e60`. These are the same logarithm and exponential wrappers recovered from the CP0 post-filter. The distinct calls and fused interpolation matter numerically; using a single power function is only an algebraic shorthand.

## C-like reconstruction

The names are descriptive. `as_i32` reinterprets a low 32-bit word. Arithmetic here is binary32 on ordinary finite gains and parameters with a valid denominator. The two transcendental names represent the local helpers, not an assertion of host-libm bit equivalence.

```c
void advance_gain(Gain *s) {
    unsigned mode = s->mode;
    int32_t n = as_i32(s->step);
    int32_t N = s->steps;
    if (mode <= 2 && (N == 0 || n >= N)) {
        s->current = s->target;
        return;
    }

    float y;
    switch (mode) {
    case 0:
        y = linear_gain(s); // See the prompt gain report.
        break;
    case 1: {
        float t = (float)n / (float)N;
        float a = log_shape(fmaxf(s->start, 1.0e-6f));
        float b = log_shape(fmaxf(s->target, 1.0e-6f));
        y = exp_shape(fmaf(t, b - a, a));
        break;
    }
    case 2: {
        float t = (float)n / (float)N;
        float u = (t * t) * fmaf(-t, 2.0f, 3.0f);
        y = fmaf(u, s->target - s->start, s->start);
        break;
    }
    case 3:
        y = fmaf(s->alpha, s->target - s->current, s->current);
        break;
    case 4: {
        float x = s->target;
        y = s->x1 * s->b1;
        y = fmaf(x, s->b0, y);
        y = fmaf(s->x2, s->b2, y);
        y = fmaf(-s->a1, s->y1, y);
        y = fmaf(-s->a2, s->y2, y);
        s->x2 = s->x1;
        s->x1 = s->x_mirror = x;
        s->y2 = s->y1;
        s->y1 = s->y_mirror = y;
        break;
    }
    default:
        y = s->target;
        break;
    }
    s->current = y;
    ++s->step; // Stored 32-bit word.
}
```

For a concrete mode-4 slot, +`0x3c` and +`0x40` hold the first and second prior targets; +`0x60` and +`0x64` hold the first and second prior outputs. The update writes target again at +`0x38` and result again at +`0x5c`. The constructor at `0x0c0e0bac..0x0c0e0bd0` seeds all six of those words with the configured initial gain. The retarget initializer at `0x0c0e0934` does not replace those histories.

Numerical examples: from start 0.25 to target 1, mode 1 gives about 0.5 at half of its steps and mode 2 gives 0.3671875 at a quarter of its steps. With the mode-3 factor 0.5, current 0.25 approaches 1 through 0.625 and 0.8125, even if the configured finite-step count is one. A mode-4 model seeded at zero and given a constant target of 1 produces about 0.00004523906 and 0.0003230057 on its first two updates. These are models, not recorded playback, measured gain or a wall-clock duration.

## Checked file spans

| Half-open unpacked range | Content and use |
| --- | --- |
| `0x0c8b00..0x0c8b04` | Lower endpoint bound for mode 1. |
| `0x0c8c1c..0x0c8c34` | Constructor divisor 1,000 followed by mode-4 words: +`0x44` `0x383dbf11` (b0), +`0x48` `0x39463b23` (b1), +`0x4c` `0x38c63b23` (b2), +`0x58` `0x3f762420` (a2), +`0x54` `0xbffb05ac` (a1, negative). |
| `0x19e15c..0x19e160` | Thumb pointer for the local logarithm veneer. |
| `0x19d88c..0x19d890` | Thumb pointer for the local exponential veneer. |

Run `python3 -B analysis/verify_xip_pcm_gain_curves.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_pcm_gain_curves.py) checks the pinned digest, code and data witnesses, and separately evaluates the synthetic examples. It does not execute firmware.
