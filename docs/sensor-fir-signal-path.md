# Sensor FIR: block history, residual sign and 160-sample staging

[Русский](sensor-fir-signal-path.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence](byte-evidence.md)

Static reconstruction of unpacked **1.1.0.90**. This follows the initialized [240-tap banks](sensor-filter-parameter-bounds.md) into their block worker, then follows the portable subtraction and staging that feed the [secondary spectral processor](sensor4-modes.md). The checked case uses 240 input samples and 240 taps. No firmware was executed and no coefficient values are reproduced.

See also: [Sensor spectral state update](sensor-spectral-state-update.md).

See also: [Sensor FIR: training accumulators and sample history](sensor-training-fir-accumulation.md).

## In-place output preserves the input history

Both selected-bank calls can pass the same sample pointer as source and destination (`0x004c5038/3a` or `0x004c565e/60` before `0x004c12a8`). The wrapper loads the state and coefficient pointers from descriptor `+4/+8`, takes the halfword tap count from `+0`, and passes tap and block counts to `0x004c10b0` (`0x004c12b0..0x004c12ce`). The checked path requires both counts divisible by four; the example here uses an exact multiple of 16 for block length.

- At `0x004c10be..0x004c10e0` the worker copies **480 input bytes** to `state+480 bytes` before any output stores. The helper `0x00554c88` copies source to destination forward by bytes (`0x00554c94..0x00554c9e`).
- The main loop sets up groups of four coefficients and advances the coefficient address by eight bytes (`0x004c10ec`, `0x004c1148..0x004c118a`). For 240 taps, each output group makes 60 inner iterations. It reads eight raw words from the DSP coprocessor and stores them consecutively in 32 bytes (`0x004c118c..0x004c11cc`). The group advances the sample window and destination by 32 bytes and repeats **15** times (`0x004c11ca..0x004c11dc`). The caller subsequently interprets the output buffer as signed halfwords.
- At `0x004c1288..0x004c129e` it copies `2 × tap_count` bytes from `state + 2 × block_count` to the start of the state buffer. For 240/240, that keeps exactly the newly appended **unfiltered input block**, not the in-place output.

```c
// Halfword arrays; copy_bytes(dst, src, count). Observed N = B = 240.
copy_bytes(state + 240, input, 480);
for (int i = 0; i < 240; i += 16)
    dsp_group16(state + i, coefficients, output + i);
copy_bytes(state, state + 240, 480);
```

`dsp_group16` denotes the vendor instruction sequence, not a callable symbol or an inferred dot-product formula. The literal at `0x004c12e0` is read by `0x004c12c0` and passed to a coprocessor instruction at `0x004c12c2` before the worker. Static host-side evidence establishes the operand and buffer layout, not the coprocessor's internal accumulation, rounding or packing semantics.

## Subtraction sign and 240-to-160 staging

After halfword filtering and the [branch-specific float reconstruction](sensor-filter-parameter-bounds.md#paired-scaling-around-the-halfword-filter), the portable path computes **`work58[i] = work50[i] − workCC[i]`**. The first pointer comes from `F+0x50` saved at `sp+0x18`, the destination from `F+0x58` saved at `sp+0x14`, and the second pointer from `F+0xcc` held in `sl` (`0x004c45c2..0x004c45ec`, `0x004c4c72/78`, `0x004c57b6..0x004c57c4`). The actual `VSUB` at `0x005422c0` subtracts the word loaded through the second argument from the word loaded through the first. These working lanes are not identified as physical microphones.

The three working arrays at `F+0x4c/+0x50/+0x58` then pass separately through the [binary32 biquad worker](sensor-decimator-math.md#filter-recurrence-and-stored-state) at `0x004c57d2/0x004c57de/0x004c57ea` and append to three arrays at `F+0x96c/+0x970/+0x974`. Each allocation is **0x500 bytes = 320 floats**; the **one shared** valid count at `F+0x978` initializes to zero (`0x004c3e4c..0x004c3e7a`). The append addresses use the same old count, scaled by four, then `0x004c582a..0x004c5832` adds the incoming count once.

```c
// Each lane is a separate 320-float work array. Known input block = 240.
for (int lane = 0; lane < 3; ++lane)
    copy_f32(queue[lane] + pending, work[lane], 240);
pending += 240;
while (pending >= 160) {
    secondary_160(queue[0], queue[1], queue[2]);  // logical inputs
    for (int lane = 0; lane < 3; ++lane)
        copy_f32(queue[lane], queue[lane] + 160, 160);
    pending -= 160;
}
```

The actual code first copies the oldest 160 words of each lane back to work buffers and calls the secondary processor at `0x004c5872`. It always folds a physical **160** words down from offset **0x280 bytes** (`0x004c5876..0x004c589c`), but decrements the logical valid count by 160 and only loops when the old count was at least 320 (`0x004c58a0..0x004c58b0`). From empty, accepted 240-sample blocks give **1, 2, 1, 2** processing calls and leave **80, 0, 80, 0** valid samples per lane. This staging is not the Q15 FIR state copy above or the FFT's own transform history.

## Exact new data span

`[0x1e8aec, 0x1e8af0)` is the four-byte FIR coprocessor operand read by `0x004c12c0`. It is not a coefficient array or a decoded register bit field. No new instruction roots were proposed.

Run `python3 analysis/verify_sensor_fir_signal_path.py unpacked.bin` for direct instruction, digest and synthetic staging checks. The model tests only the host arithmetic and copy sequence, not firmware or the coprocessor.
