# Sensor segment 2: DSP numeric tables and ANC scalars

[Русский](sensor2-dsp-tables.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence](byte-evidence.md)

Static evidence from unpacked firmware **1.1.0.90**. Sensor segment 2 maps file offset `0x1e0ca0` to load address `0x20300140`. Instruction addresses here are even Thumb execution addresses. All file ranges are half-open. The eight additions cover **468 bytes**. They do not duplicate the [fixed FFT tables](sensor-tables.md) or previously documented [binary32 trigonometric tables](sensor0-code.md#from-filter-coefficients-to-sinecosine).

See also: [Sensor filter parameter bounds](sensor-filter-parameter-bounds.md).

## Trigonometric argument reduction

The complex twiddle setup in [the factor-based FFT](sensor4-modes.md#factor-based-fft-worker) calls the binary64 trigonometric wrappers through `0x004ca458 → 0x0054f5b0 → 0x00552598` and `0x004ca470 → 0x0054f5ac → 0x00552748`. Their non-small finite paths call the same argument reducer `0x005529f8` (`0x005525c6` and `0x00552776`). Both mask the returned multiple to two bits before selecting the signed sine/cosine kernel. The generic reducer also supports large inputs; its presence does not show that the FFT's normal twiddle angles take that large-input branch.

| Unpacked range | Sensor VA | Data and evidence |
| --- | --- | --- |
| `[0x1e6eb4, 0x1e6f30)` | `0x20306354` | 31 upper words of positive binary64 `n × π/2` for `n=1..31`. The branch at `0x00552c02/08` skips the comparison for `n>31`; `0x00552c0a..0x00552c12` reads index `n-1` and compares it with the absolute input's upper word to select refinement. The adjacent 32nd stored word is excluded. |
| `[0x1e6f34, 0x1e703c)` | `0x203063d4` | Exact first 66 digits of `2/π` in base `2^24`, each in a 32-bit word. `0x00552af8..0x00552b06` passes the table to the large-angle worker `0x00553698`; `0x00553700` indexes it in four-byte steps. This is the verified numeric run, not a claim that the worker reaches every digit. |
| `[0x1e73f8, 0x1e7418)` | `0x20306898` | Four successive binary64 tail terms for π/2. The leading term comes from an instruction-local literal at `0x00553d08`, **not** from the adjacent identical stored word at file `0x1e73f0`. The shared-precision limit is loaded at `0x00553b36`; the loop at `0x00553b54..0x00553b78` reads up to four of these terms, each with an eight-byte step. With the leading term, their sum approximates π/2. The later stored terms are outside the verified extent for this caller. |
| `[0x1e7438, 0x1e743c)` | `0x203068d8` | **4**, the value at index 2 of the binary64 reduction order table. The caller supplies precision selector 2 on the stack at `0x00552b00/02` and the worker reads it at `0x005536ac`, indexes at `0x005536b0` and saves the result at `0x005536b8`. |
| `[0x1e7474, 0x1e7478)` | `0x20306914` | **9**, the analogous word at index 2 for the binary32 worker. The caller writes precision selector 2 at `0x00553268/6a`; `0x00554188/8c` consumes it. Other stored precision settings are excluded in both cases. |

## Exponential reduction

The filter setup at `0x004c6e1e` calls through `0x0054f5a0` and `0x00552978` to the binary32 exponential worker `0x00552fc8`. It reads three sign-indexed pairs of binary32 values in `[0x1e703c, 0x1e7054)`:

| Unpacked start | Pair | Use |
| --- | --- | --- |
| `0x1e703c` | +0.5, −0.5 | Biases the conversion to an integer power-of-two exponent in the larger-magnitude reduction path at `0x00553128..0x00553146`. |
| `0x1e7044` | High part of ±ln(2) | Loaded at `0x00553012`. |
| `0x1e704c` | Low part of ±ln(2) | Loaded at `0x00553016`. These split terms are subtracted before the residual is evaluated; `0x0055301a..0x00553022` shows the two separate subtractions. |

The filter constructor's helper therefore computes a binary32 exponential, rather than a setting read or table look-up by mode.

## ANC mode references and local clamp

- **Tonly reference points:** `[0x1e5d38, 0x1e5d44)` contains the three binary32 values ≈−12.1, −10.8, −9.9 read at `0x00549ef6` (candidate array indices 1–3). Mode 1's ≈−13.3 is read from the separate instruction-local literal `0x00549fa0` at `0x00549eb8`. The identical first array word at `0x1e5d34` is not read by this loop: the index starts at 1 and the incremented index is checked against 5 **before** the next load. The [mode selector](sensor-callbacks.md) compares absolute differences with these references, not successive thresholds; only a strictly smaller distance can replace the selected candidate before its separate override path.
- **Working-buffer clamp:** `[0x1e7630, 0x1e7634)` is binary32 ≈0.003 (`0x3b449ba6`), loaded at `0x004c80c0` through the address constructed at `0x004c80b4/0x004c80bc`. The code loads the first float in the local working buffer at `0x004c80b8`. For finite `v` it keeps `v` if `abs(v) <= limit`, otherwise writes `v × limit / abs(v)` back to that one location (`0x004c80c4..0x004c80da`). This is not evidence that the whole playback stream is clamped, or that the threshold is in dB.

Run `python3 analysis/verify_sensor2_dsp_tables.py unpacked.bin` to reproduce the protected-by-digest read-only checks. The remaining bytes have no classification from this pass.
