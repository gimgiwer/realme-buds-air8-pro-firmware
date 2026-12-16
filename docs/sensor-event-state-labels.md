# Sensor hub: event labels and state transitions

English | [Русский](sensor-event-state-labels.ru.md) · [Event output records](sensor-frame-processing.md) · [Noise scoring](sensor4-modes.md#noise-scoring-and-state-retention)

Stock **1.1.0.90** has **five indexed noise states** on the checked path and a separate four-state environment classifier. Counting every nearby string as another state overstates the noise dispatch. Neither list identifies app presets.

See also: [Noise thresholds and transition counters](sensor-noise-transitions.md).

See also: [Tone peaks and the four howling tests](sensor-tone-peak-classification.md).

## Indexed labels

The event dispatcher at `0x004c8cac` loads pointers in four-byte steps. These are the exact stored suffixes, in index order starting at zero.

| Table VA | Prefix | Suffixes |
| --- | --- | --- |
| `0x20306a78` | `HOWLING_STATUS_` | `INVALID`, `NORMAL`, `HOWLING`, `DUALPEAK` |
| `0x20306a88` | `NOISE_STATUS_` | `QUIET_EXTREMELY_ANC`, `QUIET_ANC`, `LOWER_ANC`, `MIDDLE_ANC`, `STRONG_ANC`, `QTY` |
| `0x20306aa0` | `WIND_STATUS_` | `INVALID`, `NONE`, `SMALL_TO_NONE`, `SMALL`, `NORMAL_TO_SMALL`, `NORMAL`, `STRONG_TO_NORMAL`, `STRONG` |
| `0x20306ac0` | `ENV_NOISE_STATUS_` | `SMALL`, `QUIET`, `MIDDLE`, `LARGE` |

The noise reset at `0x004cb648` seeds the retained and tentative states with **3**. The unsigned check at `0x004cb9e4..0x004cb9e6` admits only 0–4 to the five-way branch at `0x004cba08..0x004cba0c`. When the update flag at noise context `+0x138` equals 1, the first lane copies the retained byte to result `R+0x2a` and sets word `R+8` to 1. The old and new names come from `0x004c91de/0x004c91e2`. When the enable byte tested at `0x004c9168` differs from 1, `0x004c91f8..0x004c91fc` writes **5** instead. This is the `QTY` slot, not a sixth scored class.

The separate `NOISE_STATUS_` strings in `[0x1e6294, 0x1e630c)` include `INVALID`, `INDOOR_ANC`, `OUTDOOR_ANC`, `TRANSPORT_ANC` and `PLANE_ANC`. These are **not** targets of this six-pointer table. The next pointer belongs to the [wind detector](sensor-wind-event.md); the hold diagnostic reads it by wind index at `0x004c90fa..0x004c9102`. This does not rule out other uses of the unindexed strings.

## Hybrid tone hold

The caller at `0x004c8f52` passes the paired FF and FB tone objects to `0x004cca10`. The two per-input diagnostics use the same label table at `0x004c8eec/0x004c8efe`. The combined decision below returns only 1 or 2. For each input, `code` is byte `+5` and `value` is the float at `+0x10`. State, unsigned count and edge are stored in the FF object at `+0x24/+0x28/+0x2c`. The constructor seeds them with 1, 0 and 0. The unsigned limit is word `+0x0c` of the configuration pointed to by FF `+0x14`.

```c
edge = 0;
if (FF.code == 2 && FB.code == 2 && FF.value == FB.value &&
    state == 1 && count == 0) {
    state = 2;
    edge = 1;
} else if (state == 2 && count < limit) {
    ++count;
} else {
    edge = (state == 2 && count == limit);
    state = 1;
    count = 0;
}
return state;
```

Equality of the two finite floats is exact. After entry into state 2, the next **limit** calls retain 2 independently of the tone match. The following call returns 1 and marks an edge. A count already above the limit falls back to 1 without marking an edge. These are calls, not milliseconds.

For the first lane, an edge writes the state byte to `R+0x29` at `0x004c8f6a`; entering state 2 also zeros words `R+0x18/+0x1c` at `0x004c8f9e/0x004c8fa2` at this stage. The change diagnostic says “from” and “to”, but `0x004c8f88..0x004c8f92` passes the **same new label pointer twice**. Its text cannot recover the old value.

## Environment hysteresis

The separate call at `0x004c924e` returns the class written to control byte `C+0x10` for lane zero at `0x004c9140`. It is not the noise state in `R+0x2a`. The old and new environment labels are indexed at `0x004c9278/0x004c927c`.

At the observed length 256, `0x004c84ce..0x004c8500` computes an exclusive limit of 32: `(256 * 2000 * 0x10624dd3) >> 42` with a wide product. The routine sums **bins 1–31**, each scaled by 2⁻⁴⁶, in seven groups of four and a three-term tail. It takes the square root, divides by `128 * scale` with the float at environment object `+0x1c`, calls the [log₁₀-like helper](sensor-callbacks.md#from-the-transfer-function-to-a-mode-recommendation) at `0x0054f12c`, then multiplies by 20 and stores the score at `+0xa0`. The diagnostic calls this `noise_db`; no sound-pressure calibration follows from that name.

For finite scores and nominal integer ranges, the signed thresholds `H/M/L` at `+8/+0x0c/+0x10` are adjusted in registers by the margin `h` at `+0x14`. The byte at `+0xa4` starts at 4, a first-update marker. The comparisons at `0x004c85ce..0x004c863c` are strict. The candidate byte goes to `0x2031bca0` before the transition logic at `0x004c8670..0x004c86c2`.

```c
H += old < 3 ? h : -h;
M += old < 2 ? h : -h;
L += old < 1 ? h : -h;
next = score > H ? 3 : score > M ? 2 : score > L ? 1 : 0;
if (old == 4) return state = next;
if (next == old) return old;
n = counts[old][next] + 1;
clear_16_words(counts);
counts[old][next] = n;
if (n >= limits[old][next]) state = next;
return state;
```

Both matrices contain 4×4 words: limits at `+0x20`, counts at `+0x60`. The helper `0x00541220` clears **16 words**, not 16 bytes. The final comparison is signed. A proposal matching the current state leaves pending counts untouched. With a synthetic limit of two, starting from 0, proposals `2,0,2` therefore reach 2; `2,1,2` do not. This is not a requirement for consecutive frames.

## Data spans

The 17 new ranges cover **823 bytes**: 561 in sensor segment 2 and 262 in segment 4. Strings include their NUL terminators, not alignment gaps. The eight wind pointers at `[0x1e7600, 0x1e7620)` were already mapped and are not counted again.

| Unpacked range | Bytes | Contents |
| --- | ---: | --- |
| `[0x1e61a8, 0x1e6204)` | 92 | Four tone labels |
| `[0x1e6204, 0x1e6294)` | 144 | Five noise labels and QTY |
| `[0x1e630c, 0x1e63bc)` | 176 | Eight wind labels |
| `[0x1e63bc, 0x1e6419)` | 93 | Four environment labels |
| `[0x1e75d8, 0x1e75e8)` | 16 | Tone pointers |
| `[0x1e75e8, 0x1e7600)` | 24 | Noise pointers |
| `[0x1e7620, 0x1e7630)` | 16 | Environment pointers |
| `[0x1efed4, 0x1efedc)` | 8 | Zero and 2⁻⁴⁶ at `0x004c86c8` |
| `[0x1efedc, 0x1eff06)` | 42 | Score format |
| `[0x1eff08, 0x1eff24)` | 28 | `env_noise_detection_process` |
| `[0x1f0fb8, 0x1f0fdb)` | 35 | FF tone format |
| `[0x1f0fdc, 0x1f0fff)` | 35 | FB tone format |
| `[0x1f1000, 0x1f102c)` | 44 | Hybrid change format |
| `[0x1f102c, 0x1f1041)` | 21 | Wind hold format |
| `[0x1f3d0c, 0x1f3d1d)` | 17 | Tone version format |
| `[0x1f3d20, 0x1f3d35)` | 21 | `tone_detection_creat` |
| `[0x1f3d38, 0x1f3d43)` | 11 | `20231115_1` |

Run `python3 analysis/verify_sensor_event_state_labels.py path/to/unpacked.bin` with Capstone. This checks the pinned image and synthetic transitions without running firmware or testing the earbuds.
