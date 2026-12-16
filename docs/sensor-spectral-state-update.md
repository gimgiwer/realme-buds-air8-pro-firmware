# Sensor hub: the secondary FIR spectral update

[Русский](sensor-spectral-state-update.ru.md) · [FIR frame staging](sensor-fir-signal-path.md) · [Secondary frame geometry](sensor4-modes.md#secondary-anc-frame-geometry)

Static reconstruction of the single-partition, 320-point path in unpacked **1.1.0.90**. `F` denotes the parent FIR context and `S` the secondary context stored at `F+0x60`. `X`, `E` and `W` below are local names for DSP buffers, not names of physical microphones or firmware symbols.

See also: [Sensor spectral convergence metric](sensor-spectral-metric-readout.md).

## Inputs and initial state

The caller creates `S` for one partition (`r2=1` at `0x004c3bd2`, stored at `S+0x18` at `0x004c6c62`). Its worker call at `0x004c5872` passes the oldest 160 words of the first and second staged lanes as stack arguments; their source pointers are `F+0x4c` and `F+0x50` (`0x004c45ba..0x004c45c6`, `0x004c57c8..0x004c5812`, `0x004c583e..0x004c5870`). The first lane is joined with its preceding 160 time-domain words before the forward transform into `Xnow = S[+0x38]` (`0x004c75c4..0x004c7610`). At the end of the worker the second lane is instead prefixed with 160 **zero** words and transformed into `E = S[+0x3c]` for the **next** invocation (`0x004c8346..0x004c837e`). Both call paths multiply all output words by `N=320` after the forward wrapper, which itself multiplies by `1/N` (`0x004c9cc4..0x004c9d2e`); the two binary32 operations are not assumed to cancel bit for bit.

Each spectrum uses **320 floats**: DC at word 0, 159 complex pairs at words `(2*k-1, 2*k)` for `k=1..159`, and the real Nyquist value at word 319. The real transform writes the sum and difference to the endpoints (`0x004c9f3a..0x004c9f5a`); the update handles those two words as scalar products and only passes **159 pairs** to the complex worker (`0x004c7f7e..0x004c7fa6`, `0x004c8050..0x004c809a`).

The constructor clears `E`, historical `Xprev = S[+0x40]` and the scalar at `S+0xac` (`0x004c7196..0x004c719e`, `0x004c721a..0x004c721e`, `0x004c7238..0x004c728e`). For this constructor call the initial `W = S[+0x44]` row is also zero: its real seed comes from the caller's zero `cfg+4` (`0x004c3bd0..0x004c3be8`), its imaginary seed is zero, and its DC and Nyquist seeds are explicitly written (`0x004c7290..0x004c731e`, `0x004c744e..0x004c7452`). In contrast, the two 161-float running power arrays `S[+0x48]` and `S[+0x54]` start at **10.0** in every bin (allocations at `0x004c6d60..0x004c6d7c`; binary32 `0x41200000` and inclusive loop at `0x004c7456..0x004c74b4`). Their later [power smoothing and bin weights](sensor4-anc-constants.md#secondary-anc-spectral-weights) are separate from the coefficient recurrence below.

## Coefficient recurrence and convergence metric

The update consumes the **historical** `Xprev` and the previous second-lane spectrum after per-bin real weighting (`0x004c7f7c..0x004c7fc4`; `0x00541fcc` applies one real weight to both words of each complex pair). The complex helper at `0x004c12e4` implements `conj(Xprev)*Eweighted`, so the imaginary word is `Xr*Ei - Xi*Er`, not the reverse (`0x004c1300..0x004c1330`, also `0x004c157c..0x004c15aa` for the tail). The result is scaled by the partition float at `S[+0x90][0]` (`0x004c8090..0x004c80a4`). The optional partition-weight recomputation preceding the power update requires nonzero `S+4` and `S+0x58`; both start at zero on this constructor path (`0x004c7614..0x004c762e`, `0x004c3bd4/0x004c6c46..0x004c6c4e/0x004c6e18..0x004c6e1a`). That optional calculation is not the gate for the coefficient step: `0x004c7fbc..0x004c7fc8` checks the partition count instead.

**Before** limiting the step, the worker stores the sum of its 320 squared words at `S+0xac`. This is the `dot(delta,delta)` call at `0x004c80a8..0x004c80b0`; `0x00542184..0x0054220e` starts from zero, uses multiply/fused multiply-add groups and writes the result. It is the value returned by the [FIR convergence getter](sensor-fir.md#when-the-adaptive-path-updates) at `0x004c8404`, not input power, the norm of the coefficients or the norm after clipping. In the shown single-partition path there is only one write per spectral update; no sum across partitions is formed.

For finite values, every interior complex step with magnitude strictly above the binary32 threshold `0x3b449ba6` (≈0.003) has both components multiplied by `limit/magnitude` (`0x004c821c..0x004c82f0` and the remainder at `0x004c80f0..0x004c81ae`); DC and Nyquist each use `(d*limit)/abs(d)` above the same threshold (`0x004c80b4..0x004c80da`, `0x004c81b4..0x004c81d4`). This extends the [DC-only witness](sensor2-dsp-tables.md#anc-mode-references-and-local-clamp) to all bins of a **coefficient increment**, not a clamp on the resulting coefficients or on playback. Finally the code scales the old row by the live float `S+0x0c` and adds the limited step in place (`0x004c8024..0x004c8040`). Only then does it store `Xnow` into history (`0x004c82f8..0x004c8342`); a newly computed `Xnow` does not replace `Xprev` before the multiply.

```c
// One partition, finite values; pack/unpack retain real-only endpoints.
Complex d[161];
for (int k = 0; k <= 160; ++k)
    d[k] = (conj(Xprev[k]) * Eweighted[k]) * partition_gain;
S.step_square_sum = dot_words_320(pack(d), pack(d));
for (int k = 0; k <= 160; ++k)
    W[k] = S.retention * W[k] + limit_step(d[k], k, 0.003f);
Xprev = Xnow;
E = fft_with_prefix(zeros_160, second_lane_160); // stored for next call
```

With zero historical spectra and zero initial coefficients, the first update has zero delta for finite intermediates even if the current input is nonzero. This is a startup consequence of the buffers and order of writes, not a measured warm-up time or proof that a particular ANC mode is active.

## Exact new data spans

| Half-open unpacked range | Value and observed use |
| --- | --- |
| `[0x1cb0b4, 0x1cb0b8)` | Binary32 +0.0 at VA `0x00542214`, read at `0x00542184` to initialize the step's square-sum accumulator. |
| `[0x1efb90, 0x1efb94)` | Binary32 +0.0 at VA `0x004c8384`, read at `0x004c8346` and passed to the floating-point fill at `0x004c834e`. |

The eight bytes above are separate literals. The limit and smoothing constants are already typed elsewhere. Reproduce the static checks with `python3 analysis/verify_sensor_spectral_state_update.py path/to/unpacked.bin` (Capstone). No firmware code or hardware was run.
