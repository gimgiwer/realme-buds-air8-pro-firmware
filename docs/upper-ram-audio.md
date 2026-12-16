# Main upper SRAM: float FFT, FIR and dynamic EQ kernels

English | [Русский](upper-ram-audio.ru.md) · [Firmware map](firmware-map.md) · [Hearing and ear scan](hearing-and-ear-scan.md) · [Playback dynamic EQ](xip-audio-tail.md)

Firmware **1.1.0.90** runs a set of float audio kernels from upper SRAM. The code at file `0x019b88` has load address `0x2015c000` and instruction alias `0x0035c000`; addresses in the following tables use the instruction alias. XIP addresses are prefixed `0x0c`; the FFT tables use the flash-data view. These are static code and data relationships, not a count of active audio features.

See also: [Upper-RAM voice processing helpers](upper-ram-voice-init.md).

See also: [Spatial FIR: reversed taps and history across blocks](upper-ram-spatial-fir-block.md).

## Real FFT entry points and output layout

| Role | Upper-SRAM entry | XIP veneer | Example caller |
| --- | --- | --- | --- |
| FFT wrapper creation | `0x0035c088` | `0x0c1b5eb0` | `0x0c0e45ca` |
| Wrapper destruction | `0x0035c0e0` | `0x0c1b5480` | `0x0c0e46da` |
| Wrapper processing | `0x0035c104` | `0x0c1b56f0` | `0x0c0e4864`, `0x0c0e4f4a` |
| Raw transform | `0x0035d05c` | `0x0c1b5600` | `0x0c09237e` |
| Raw initializer | `0x0035d134` | `0x0c1b5ec0` | `0x0c09299a` |

- The wrapper's diagnostic at `0x200c59e4` identifies a CMSIS single-precision FFT. The type of FFT and table layouts below were recovered from this image; the string is not a version identifier. The raw initializer tests exactly **128, 256, 512** real samples. Other lengths return −1 at `0x0035d144`. Three Thumb pointers at `0x0035d158..0x0035d164` select the size-specific initializer. They bind a complex transform of half the real length. Larger complex-transform comparisons in the raw routine are not additional accepted lengths of this real initializer.
- The ear scan passes **256** at `0x0c092992..0x0c09299a` and uses the raw transform, preserving the earlier finding that the scan itself reorders the second packed word after its FFT call. The other XIP analyzer constructs the wrapper with layout flag 1 at `0x0c0e45c4..0x0c0e45ca`. It selects 128/256/512 transform samples for frame sizes **60 or 64 / 120 or 128 / 240 or 256**, respectively (`0x0c0e449a..0x0c0e44e4`, `0x0c0e4668..0x0c0e46a8`). This sizing is not a new audio sample-rate table.
- The wrapper copies the input to scratch at `0x0035c11c`, calls the forward transform at `0x0035c12a`, and conditionally reorders the result. In the native packed layout, DC is word 0, Nyquist word 1, and each interior bin follows as a real/imaginary pair. With layout flag 1 the wrapper leaves DC first, moves the interior pair stream one word earlier, and puts Nyquist at word `N−1` (`0x0035c132..0x0035c158`). The analyzer squares the two endpoints individually at `0x0c0e4870` and `0x0c0e48b0`; between them it sums the pair's squares at `0x0c0e488e..0x0c0e4892`. These operations produce `N/2+1` power values, not `N` complex bins.

### Companion tables in Main XIP

All locations in this table are **unpacked file offsets**, not runtime addresses. The three 16-byte descriptors contain a length halfword at `+0`, twiddle pointer at `+4`, swap-table pointer at `+8`, and a halfword **entry count** at `+0xc`.

| Real N | Complex size / radices | Descriptor | Swap table / stored halfwords | Complex twiddles | Real-fold twiddles |
| ---: | --- | --- | --- | --- | --- |
| 128 | 64 / 8×8 | `0x1fc560` | `0x1fc4d0` / 56 | `0x1fd170` | `0x1fd370` |
| 256 | 128 / 2×8×8 | `0x1fc540` | `0x1fbfc0` / 208 | `0x1fc570` | `0x1fd570` |
| 512 | 256 / 4×8×8 | `0x1fc550` | `0x1fc160` / 440 | `0x1fc970` | `0x1fd970` |

The forward path at `0x0035d09e..0x0035d0d8` reads two offsets per swap. Each offset is aligned to an eight-byte complex sample. Starting with an identity array, applying the embedded swaps produces exactly the digit-reversal permutation of the listed radices. All complex pairs match `(cos(2πk/M), sin(2πk/M))` for `M=N/2`, and all real fold pairs match `(sin(2πk/N), cos(2πk/N))`. The absolute error of every binary32 element against the formula is below `3e-8`. The 10 annotated flash spans cover exactly `0x1fbfc0..0x1fe170`. These are **not** the fixed-point CELT tables in [the separate Opus pass](xip-post-sensor.md).

## Filters and per-band processing

- **Float FIR.** The spatial path's initializer (`0x0c0e0734` → `0x0035df14`) takes a tap count, coefficient pointer, state and block size; it clears `(taps + block − 1) × 4` bytes of state. The adjacent direct FIR worker at `0x0035db04` is reached from spatial processing at `0x0c0e082c`. Its scalar remainder sums coefficient/input products at `0x0035de42..0x0035de56`, separate from the bulk loop. Only the scalar tail passes through `0x0035de64`. A full 128-sample block enters the [history update](upper-ram-spatial-fir-block.md) at `0x0035de66` and retains `taps−1` state values. The linked spatial settings still supply 64 taps and 128 samples per full block; the kernels are not hardwired to those values.
- **Integer-factor resampling.** The named `integer_resampling_process_f32` chooses the downsampling worker `0x0035d7a0` or the interpolation worker `0x0035df38` at `0x0c0de1fa..0x0c0de248`. The initializer at `0x0035dad0` checks block length divisibility by the factor; counterpart `0x0035e360` checks coefficient count divisibility. The interpolation worker uses factor-spaced coefficient access, then writes multiple output phases; the direct FIR and the interpolation routine are not the same call. None of these kernels establishes an external codec or hardware sample rate.
- **Dynamic EQ.** The playback worker calls `0x0035ed84` from `0x0c0de8c6` to analyze per-band signal. Each 32-byte section has five coefficient words, two recurrence states and a last-output word. The loop (`0x0035ed9c..0x0035edea`) evaluates `y = b0 × x + d1`, then replaces `d1` with `b1 × x − a1 × y + d2` and `d2` with `b2 × x − a2 × y`. This is a transposed direct-form-II biquad; the coefficient order in this section is `a1,a2,b0,b1,b2`. The helper `0x0035ed68` clears the three final words of each section, not the coefficients. Separate in-place output filtering calls `0x0035d2e0` at `0x0c0dea1c` and `0x0c0ded56`; it steps 20 bytes per coefficient record. The fast exponent helper `0x0035edf8`, called twice by playback DEQ setup, is a separate arithmetic routine with eight local constants, not another section table. The existence of these routines does not establish that playback dynamic EQ is enabled in a particular session.

## Byte evidence and reproduction

The bounded Thumb walk starts at 19 entries checked against their callers and veneers and three size-specific entries checked through the local FFT dispatch. It covers **2,811 candidate instructions / 9,128 bytes** in `(0x0035c088..0x0035e394, 0x0035ed68..0x0035ee80)`. These are candidate code bytes, not a complete function or runtime census. The only special no-fallthrough rule applies to the unconditional call `0x0035c0d8` → `0x002b4a48`, the terminal diagnostic path already traced in [CP slot 0](cp0-tail.md). Its following word is the diagnostic string pointer, not Thumb instructions. Other external calls are not assumed terminal.

Run `python3 analysis/verify_upper_ram_audio.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_upper_ram_audio.py) validates owners of the candidate roots, the map's 22 literal words and code/data separation, and independently regenerates the swap permutations and twiddle values. `--ranges` prints 20 disjoint documented spans (8,712 bytes: 88 upper SRAM literals and 8,624 flash bytes). No firmware execution, device or network is needed.
