# ANC assist: 126 table words represent a 500-step cycle

English | [Русский](xip-pilot-quarter-wave.ru.md) · [Pilot parameters](xip-anc-assist-pilot-config.md) · [Gain update](xip-wd-guarded-state-step.md)

The local pilot calculation in firmware **1.1.0.90** stores a quarter wave, not a 500-element buffer. All **126 signed 32-bit words** agree exactly with `round(0.014 × 2²³ × sin(π × k / 250))` for integer `k` from 0 through 125. This is a numerical match to the stored values, not a claim about the original table generator. It does not specify the physical output level or frequency.

See also: [Pilot callback, sample count and rate](xip-pilot-reference-callback.md).

## Where the lookup runs

The wrapper at `0x0c0f7138` reads the context and returns if it is null. A non-null context reaches `0x0c0e24f0`. That function tests the word at +`0x2c`. When it is zero, a nonzero gain-update latch at `0x200deabc` can still allow processing. If neither condition holds or the worker at +`0x648` is absent, the [byte-fill path](ram1-utilities.md) clears four bytes per requested output word and a separate state byte. Otherwise `0x0c0e2506` calls `0x0c0e3564`, which obtains a scalar from the worker at +`0xb5c` and calls `0x0c0e3c6c`.

Initialization stores zero into phase word `0x200deac0` at `0x0c0e3bcc`. The ordinary loop loads the phase and the table pointer at `0x0c0e3d2a..0x0c0e3d30`. The compares use 374, 249 and 124, not rounded quadrant endpoints. The four cases for the current phase `p` are:

| Phase | Signed value | Table indices |
| --- | --- | --- |
| `0..124` | `+T[p]` | `0, …, 124` |
| `125..249` | `+T[250 − p]` | `125, …, 1` |
| `250..374` | `−T[p − 250]` | `0, …, 124` |
| `375..499` | `−T[500 − p]` | `125, …, 1` |

Only one quadrant uses index 0 with a positive sign and only one with a negative sign. The two endpoints at index 125 give +117441 and −117441. At phase 499 the value is −1476, then the increment wraps the phase to zero. The normal loop stores its next phase at `0x0c0e3f12`. It advances per local lookup, not necessarily once per final PCM word.

## The table is not the final gain

Each signed value converts to binary32 and is multiplied by the value at `0x200ca778`. There is a separate branch at `0x0c0e3d9e..0x0c0e3dac` that can add a signed halfword. The product at `0x0c0e3dd0..0x0c0e3dd8` then uses another factor from `0x200ca774` multiplied by the current gain. The [gain ramp](xip-wd-guarded-state-step.md) distinguishes the current and target values. These operations precede the output grouping and do not establish which path is active on a device.

## File evidence

The table occupies `[0x204368,0x204560)` in the unpacked file, at flash alias `0x2c21c368`. The ordinary lookup reaches every one of those 504 bytes. The eleven other indexed spans total 56 bytes: context and zero-path state at `0x0df14c` and `0x0ca52c`; phase, multiplier and latch literals at `0x0cbc24`, `0x0cbc30` and `0x0cbc68`; gain, threshold, step, multipliers, phase, latch and table operands at `0x0cbfa0`, `0x0cbfac`, `0x0cbfc4`, `0x0cbfcc`, `0x0cbff8` and `0x0cc004`. The walk follows the direct tail branch at `0x0c0f7144` and stops the two proven terminal calls at `0x0c0e4260` and `0x0c0e427a`. The [checker](../analysis/verify_xip_pilot_quarter_wave.py) verifies the pinned image and all 500 phase positions without running the firmware.

```sh
python3 analysis/verify_xip_pilot_quarter_wave.py unpacked.bin
```
