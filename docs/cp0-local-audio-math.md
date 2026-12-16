# CP slot 0: local PCM synthesis and fade on loss

English | [Русский](cp0-local-audio-math.ru.md) · [Concealment call paths](cp0-tail.md)

This static trace of **1.1.0.90** follows the ordinary missing-PCM callback at `0x0020d49c`. It describes local sample arithmetic, not Bluetooth framing or tested output on an earbud.

## A 20-sample, eight-history synthesis step

On a branch of the first consecutive missing block, `0x0020db18..0x0020dbb4` builds **20 signed samples** from nine taps of input history and nine signed coefficients. The output pointer advances by two bytes from stack +0x68 to +0x90. A separate loop scales those same 20 samples by the halfword at state +0x5e6. At `0x0020dc12..0x0020dc22` the caller passes the resulting buffer, the coefficients from state +0x5c2, and eight seed samples from state +0x5b2 to `0x00209ae4`. Its sample count is explicitly 20.

That helper copies eight seed halfwords into the space immediately before its output. Each iteration then loads **one new input and the preceding eight outputs**. Outside saturation, the new output is `(a[0]*x[n] − 2*sum(a[k]*y[n−k], k=1..8) + 4096) >> 13` with arithmetic right shift. The implementation uses signed-halfword multiplies and saturating doubles/subtractions, followed by a guarded left shift and rounding at `0x00209b24..0x00209b3e` and `0x00209bdc..0x00209bf8`. This is recursive synthesis, distinct from the first nine-tap input-history step. The caller copies the 20 resulting halfwords into working state at +0x450 before returning to the main missing-block logic.

## Longer runs of missing PCM

The branch at `0x0020d670..0x0020d68a` separates consecutive missing-block counts **1–2**, **3–6**, and **7 or more**. For 3–6, it loads a signed halfword at index `count − 3` from the slope table via `0x0020d71e..0x0020d722`. The four entries read by this path are **−52, −69, −104, −207**. The first loop applies the signed Q15-scale ramp to **120 working samples**, starting with gain 32767 and adding the selected slope after each sample (`0x0020d730..0x0020d74c`).

For counts 3–5 the ramp continues across the next **177 working samples** at `0x0020dcf4..0x0020dd16`. At count 6, the initial 120 are still scaled, but the next 177 are cleared at `0x0020d762..0x0020d772`. At 7 or more, `0x0020d68c..0x0020d69e` clears the full 297-halfword working region before calling `0x0020ccb4` at `0x0020d6de`. The 297 samples are working storage, not a radio block or observed silence.

## Exact inline pool

The previously generic half-open file span **`[0x02aab4, 0x02aac8)`** holds five words. This refines its label as `cp0-plc-synthesis-and-ramp-literals`, without adding bytes or walk roots.

| File word | Value | Direct use |
| --- | --- | --- |
| `0x02aab4` | `0x2001e6b4` | Pointer to the four signed fade slopes described above. |
| `0x02aab8` | `0x2001ea68` | Pointer used in the separate local sample lookup at `0x0020d78e..0x0020d7b4`, with index masked to 7 bits. |
| `0x02aabc` | `0x7fff0000` | High-halfword blend weight 32767, used to compute a complementary weight. |
| `0x02aac0` | `0x06660000` | High-halfword increment 1638 in a different 20-sample blend at `0x0020d58c..0x0020d5f8`. |
| `0x02aac4` | `0xffff0000` | High-halfword mask used before that blend's weight subtraction and in the local lookup index loop. |

Reproduce with `python3 analysis/verify_cp0_local_audio_math.py unpacked.bin` (Capstone 5). The checker reads the known unpacked image and does not run firmware.
