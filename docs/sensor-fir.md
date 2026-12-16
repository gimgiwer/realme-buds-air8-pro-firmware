# Sensor hub: adaptive ANC stages and FIR coefficients

English | [Русский](sensor-fir.ru.md) · [DSP entry points](sensor-dsp.md)

[Follow the capture and CP callback graph](sensor-callbacks.md) for lane selection and the split between producer-side and CP event processing.

In **1.1.0.90** the FIR-LMS routine processes **240-sample input frames** but prepares **160 signed filter coefficients** per update. It can replace an older set, roll back to one, or send zeros. Reaching the conversion loop does not guarantee a hardware update: there are separate controller, counter, channel and initialization checks.

See also: [Five input planes and two high-pass sections](xip-fir-assist-front-end.md).

See also: [FIR stage counters and coefficient updates](sensor-fir-stage-config.md).

See also: [Sensor FIR: which taps the quantizer reads](sensor-fir-tap-layout-and-raw-quantization.md).

## Call graph anchors

The table gives one direct `BL` and one reference to a diagnostic name for each entry. Code addresses use the sensor Thumb view. The file column is the entry's offset in the unpacked image. No device code was run.

| Diagnostic name | Entry | File | Call site | Instruction(s) referencing name |
| --- | ---: | ---: | ---: | --- |
| `voice_assist_anc_ff_fir_lms_process` | `0x004c07b8` | `0x1e7fc4` | `0x004c0a3e` | `0x004c0876` |
| `voice_assist_fir_lms_update_cfg` | `0x004c06e8` | `0x1e7ef4` | `0x004c07d4` | `0x004c06f0` |
| `detect_fir_convergence` | `0x004c656c` | `0x1edd78` | `0x004c58be` | `0x004c659a` |
| `backtracking_fir_coeff` | `0x004c600c` | `0x1ed818` | `0x004c495c` | `0x004c6026/0x004c6036` |
| `anc_ff_fir_lms_reset_ff_FIR` | `0x004c662c` | `0x1ede38` | `0x004c0766` | `0x004c6676` |
| `dsp_set_anc_fir_cfg` | `0x004c05d8` | `0x1e7de4` | `0x004c5e80` | `0x004c0642` |
| `anc_fir_coeff_config_init` | `0x004c0e78` | `0x1e8684` | `0x004c0936` | `0x004c0e84` |
| `anc_fir_set_coeff_q23` | `0x004c0f84` | `0x1e8790` | `0x004c063c` | `0x004c0fec` |
| `anc_fir_set_coeff_ch_q23` | `0x004c0d7c` | `0x1e8588` | `0x004c0fb8` | `0x004c0e4c` |

## Stage numbers have names

The wrapper uses control block `B = 0x20306a18`: previous stage byte at `+4`, current at `+5`, counter at `+8`. The stage-change log at `0x004c0874..0x004c0886` looks up both bytes in the pointer table at `0x203051e4` (file `0x1e5d44`). These are **internal stages**, not app mode IDs or return codes.

| Stage | Label | Stage | Label |
| ---: | --- | ---: | --- |
| 0 | `IDLE` | 5 | `WAITING ADAPTIVE ANC ON` |
| 1 | `SKIP` | 6 | `ADAPTIVE IIR` |
| 2 | `PNC` | 7 | `ADAPTIVE ANC` |
| 3 | `WAITING ANC ON` | 8 | `NORMAL ANC` |
| 4 | `ANC` | 9 | `WAITING ANC OFF` |

- At `0x0054a098..0x0054a0c6` initialization sets stage counter limits at `B+0x0c/0x10/0x14/0x18/0x1c` to **133, 80, 133, 6, 1**. The wrapper increments the counter after calling the processor. Equality with the stage-specific limit drives 2→3, 3→4, 5→6 and 6→7. Stage 4 also consults a mode helper and the low byte of the processor result: it can go to 5 or 8. The limits are not elapsed milliseconds.
- Before processing, `0x004c06e8` scans bits 0–10 of `B+0x28` in ascending order, clearing each handled bit. Its `TBB` at `0x004c071c` covers 0–7. Bit 3 calls the FIR reset with channel map 1 and sets stage 5; bit 4 sets stage 8. Both zero the counter. Bits 2, 5 and 8–10 reach the diagnostic path. This mask can change the stage independently of the counter.
- At `0x004c07e2..0x004c0804` the wrapper subtracts one float vector from another, producing 240 differences. At `0x004c0824` it passes a pointer to three input pointers (the third is the difference buffer), length 240, current stage, a controller pointer and channel map 1 after the FIR context. The processor's own `TBB` at `0x004c4744` indexes `stage - 2` after an unsigned bounds check. Stage 7 goes to `0x004c4818`; 6, 8 and 9 share `0x004c4750`.

## When the adaptive path updates

Let `F` denote the context returned by `anc_ff_fir_lms_create`. The constructor clears the latch and counters at `F+0x1c0..0x1cf` and copies the threshold from configuration `+8` to `F+0x1d0`. It initializes the coefficient record `C = 0x2031bca8` with 0 at `+0`, 160 at `+4` and 0 at `+8` (`0x004c2f9a..0x004c2fb0`). Coefficient words start at `C+8`.

**Convergence.** The getter at `0x004c8404` reads a float at offset `+0xac` of the object pointed to by `F+0x60`. For the checked secondary path, this is the [sum of squared spectral updates before limiting](sensor-spectral-state-update.md). When the latch byte `F+0x1c1` is clear, `detect_fir_convergence` increments `F+0x1c4` if this value is **strictly below** the threshold. For finite values, equality or above resets the count. Reaching exactly 30 writes halfword `0x0101` at `F+0x1c0`. This is not the only way to latch: at `0x004c48d0..0x004c48ec`, a positive signed limit at `F+0x34` exceeded by `F+0x3c` can set the same halfword. The latched branch at `0x004c48f6` increments the two words at `+0x1c4/+0x1c8` and returns 5.

**Permission and cadence.** On the unlatched path, a nonzero controller byte at `F+0x1ab` increments `F+0x1c8`. Bit 0 at `F+0x1ac` must be set to continue past `0x004c492a`. After the convergence check, `0x004c58c2..0x004c58c8` tests the low two bits of `F+0x3c`. Only zero reaches coefficient extraction at `0x004c5908`. This is a modulo-four condition, not proof of one update every four input frames.

**Range and history.** Only the first extracted float at `*(F+0x5c)` is compared with ±0.9. Both binary32 endpoints pass. Outside that interval, the branch at `0x004c5a98` restores 160 words in reverse order from the buffer pointed to by `F+0x128`, calls `0x004c840c` and logs the bound violation. For accepted finite data, the loop starting at `0x004c5976` clamps each tap to [−1, 1]. It writes three layouts: contiguous at `0x20322108`, reversed through `F+0x128`, and spaced 12 words apart at `0x20320308`. The latter two serve different layouts; the Q23 conversion below reads the original contiguous input, not the clamped history.

At `0x004c5baa` helper `0x004c65ec` shifts three 160-float history blocks. The copy helper at `0x005410c4` reads `r0` and writes `r1`, in that order:

```text
F+0x1d4 ← F+0x454
F+0x454 ← F+0x6d4
F+0x6d4 ← 0x20322108
```

With the controller byte clear, `0x004c494c` tests the stored byte `F+0x197`. If nonzero, it passes the oldest block at `F+0x1d4` to `backtracking_fir_coeff`, which converts it, calls the setter, then copies the oldest block over the other two. Whether or not rollback ran, `0x004c497a..0x004c4986` stores `F+0x1c8`'s current value plus 25 at `F+0x1cc` and returns 3. A normal update at `0x004c5e64` skips the setter while the former is **unsigned less than** the latter.

## From float to the coefficient banks

The normal loop at `0x004c5bbe..0x004c5d08` and rollback loop at `0x004c61fc..0x004c634a` each contain 20 groups of `VLDR / VMUL.F32 / VCVT.S32.F32 / VSTR`. The byte offset advances by `0x50` until `0x280`: eight iterations, **160 words**. The multiplier is binary32 `0x4afffe00` = **8,388,352** (2²³ − 256), not 2²³. For finite in-range products the signed conversion truncates toward zero. A separate diagnostic path at `0x004c6040` scales signed values back by 2⁻²³.

The three callers at `0x004c5e80/0x004c6354/0x004c6652` request the same configuration type 1, for normal update, rollback and reset respectively. The reset clears the coefficient words before calling the setter and clears 480 floats starting at `F+0x1d4` afterwards.

| Type / map | Data pointer / length field | Selector passed to `anc_fir_set_coeff_q23` | After initialization |
| --- | --- | ---: | --- |
| 1 / 1 | `C+8 / C+4` | 0 | Calls channel writer |
| 1 / 2 | `C+8 / C+4` | 1 | Returns without calling writer |
| 4 / any | `C+0x1f78 / C+0x1f74` | 3 | Calls channel writer |
| 8 / any | `C+0x2f30 / C+0x2f2c` | 2 | Returns without calling writer |

Here `C` denotes the supplied record base; types 4 and 8 describe other branches, not observed requests at those three calls. The setter first tests the ready byte at `0x20322b94`. If clear, it logs an initialization diagnostic and returns −1; the outer wrapper does **not** propagate that result.

Initialization at `0x004c0e78` reads channel orders from 10-bit fields starting at bit 3 when the corresponding enable bits are set. The writer compares the requested word count with the stored order (unsigned), takes a diagnostic branch if the order is smaller, and otherwise copies the words and zero-fills any remaining slots. A status bit selects one of two destinations: `0x4030d000/0x40309000` for selector 0 and `0x4030f000/0x4030b000` for selector 3. The code requests a switch and waits for the status change. This supports double-buffered coefficient loading; it does not identify a physical left or right earbud, or prove that a switch succeeded on hardware.

## Reproduce

```sh
python3 analysis/verify_sensor_fir.py unpacked.bin
```

The [verifier](../analysis/verify_sensor_fir.py) checks the image digest, nine call/name pairs, stage labels and dispatch tables, selected branches and both conversion loops, including every load/store displacement in their vector arithmetic. It checks bank and order references, not live register values, controller settings or the acoustic result.
