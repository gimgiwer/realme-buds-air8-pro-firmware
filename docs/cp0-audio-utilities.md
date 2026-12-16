# CP slot 0: sample headroom and RMS utilities

English | [Русский](cp0-audio-utilities.ru.md) · [Other slot-0 audio code](cp0-code.md)

In firmware **1.1.0.90**, three audio math helpers in CP text slot 0 are called through ordinary MCU veneers. The signed-16 and binary32 RMS paths converge on the same MCU result slot. A separate complex-pair RMS helper already reachable in the existing walk shares their square-root primitive. This is static code evidence, not a measured level or gain change.

See also: [CP0 voice DSP math](cp0-voice-nominal-math.md).

See also: [CP0 FFT construction, packing and scaling](cp0-audio-transform.md).

See also: [Voice scene history and decisions](xip-voice-scene-analysis.md).

## Three grounded entries

| Role | CP instruction entry | XIP veneer | Example MCU call |
| --- | --- | --- | --- |
| Signed-16 block headroom | `0x00207f38` | `0x0c1b5730` | `0x0c105bf2` |
| Signed-16 RMS with a scale exponent | `0x00207fe4` | `0x0c1b6610` | `0x0c1072a8` |
| Binary32 RMS | `0x00208088` | `0x0c1b6130` | `0x0c107436` |

Each veneer loads an odd Thumb pointer from its word at +12, preserves `r0`, and transfers control via `bx ip`. The table gives the even instruction addresses, without the Thumb bit.

## Headroom is metadata, not amplification

Starting at `0x00207f52`, the routine scans signed halfwords and retains the greatest absolute magnitude. It treats −32768 as 32767 for this calculation (`0x00207f56`, `0x00207f90`). For a positive peak, it counts left shifts until the magnitude reaches at least `0x4000` (`0x00207f74..0x00207f8a`), so peaks already at or above that threshold return 0. An empty or all-zero block also returns 0. It does not write the samples. In the verified caller, `0x0c105bf6` stores the returned exponent as a halfword at descriptor +0x0a after the sample conversion loop.

## RMS, not mean-square power

- **Signed-16 input.** At `0x00208006..0x00208026` each word supplies two signed halfwords. `SMLALBB` and `SMLAL` add both squares to a 64-bit accumulator. The loop reads complete pairs: for positive odd sample counts it omits the last unpaired halfword, but the divisor at `0x00208054` is the original count. After converting the accumulator to binary32, the routine takes the square root and applies the scale at `0x00208058..0x0020805c`. For ordinary shift exponents `e` with `|e| ≤ 30`, that multiplier is `2^-e`: a reciprocal of a shifted one for positive `e`, or a shifted one otherwise. No capture-level effect or use of odd counts on a device is inferred.
- **Binary32 input.** The loop at `0x00208094..0x0020809e` reads each float and uses a fused multiply-add to accumulate its square. It divides by the positive count at `0x002080a8` and tail-branches at `0x002080ac` to the same square-root helper `0x002081d8`.
- **Common result and complex variant.** The MCU checks local format values `0x0200` and `0x0403`; both paths store the result at +0x1c via `0x0c1072b8`. Before computing the new value the worker shifts the two prior results to +0x14 and +0x18. Separately, the existing helper `0x00207fa0` computes `sqrt(mean(real² + imag²))` across an inclusive complex-bin interval. The call at `0x00205e1a` passes bins 4 through 12 (nine pairs); the caller adds the binary32 value of `1e-10` to an RMS denominator before dividing at `0x00205e48..0x00205e56`. These local representation fields and frequency-bin indices are not Bluetooth protocol parameters.

## Exact literal and padding spans

File intervals are half-open in the unpacked image. The zero words are verified PC-relative floating-point literals; the two NOPs align following literal words and are not seeded as instructions.

| Unpacked range | Bytes | Annotation |
| --- | ---: | --- |
| `[0x022fc0, 0x022fc4)` | 4 | `cp0-band-ratio-epsilon` |
| `[0x025106, 0x025108)` | 2 | `cp0-complex-rms-align` |
| `[0x025108, 0x02510c)` | 4 | `cp0-complex-rms-zero` |
| `[0x0251aa, 0x0251ac)` | 2 | `cp0-s16-rms-align` |
| `[0x0251ac, 0x0251b0)` | 4 | `cp0-s16-rms-zero` |
| `[0x0251d8, 0x0251dc)` | 4 | `cp0-f32-rms-zero` |

Adding the three veneer-backed roots changes the conservative CP0 walk from 41,812 to **42,114 instruction-candidate bytes**, with **302 new candidate bytes**, no removals and no overlap with the 20 typed bytes above. The existing complex helper is not a new root. No full coverage of the surrounding slot is claimed.

**Reproduce:** `python3 analysis/verify_cp0_audio_utilities.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_cp0_audio_utilities.py) only reads the known unpacked image.
