# Main RAM2: signed-16 resampling recurrence

English | [Русский](ram2-resample-recurrence.ru.md) · [RAM2 wrappers](ram2-utilities.md#sample-rate-processing-callbacks) · [Stored coefficients](ram2-tail.md#iir-ratio-selection-and-four-coefficient-records) · [Voice PCM](call-audio.md)

In **1.1.0.90**, the checked 32→16 kHz local voice path first runs a four-section floating-point IIR on each of four interleaved signed-16 lanes. It rounds and saturates back to signed 16-bit, then keeps every other **complete group of four lanes**. This describes the linked path, not microphone identities or a measured capture.

See also: [Main voice PCM adapter](main-voice-pcm-adapter.md).

See also: [RAM2 sample repetition before filtering](ram2-rate-expansion.md).

See also: [RAM2: four-lane decimation and rounding order](ram2-four-lane-decimator-replay.md).

## From the factory to one section

The voice setup at `0x0c1a95e0..0x0c1a95f0` supplies 32 kHz, 16 kHz and four lanes. Its constructor call at `0x0c10005c` passes width 16; the rate selector and factory send mode 4 to `0x0c1b4616`. That branch installs factor 2 and RAM2 callback `0x002c2e48`, using the four-section table at file `0x016cbc`. The ordinary capture call at `0x0c0ffca0` passes the same buffer as input and output.

Each 24-byte source row is `[tag:u32, a1:f32, a2:f32, b0:f32, b1:f32, b2:f32]`. The checked rows have low tag byte 1; `0x0c0e1bb0..0x0c0e1bc6` loads the five values. The initializer at `0x0c0e1b26..0x0c0e1b68` zeroes four floats per section and writes coefficients in **`[b0, b1, b2, −a1, −a2]`** order. That is **16 bytes of state** `[x1, x2, y1, y2]` and **20 bytes of coefficients** per section per lane. A lane is an interleaved sample position, not a physical microphone assignment.

## Reconstructed processing order

This C-like sketch is algebraic; it does not prescribe the VFP summation order for every unrolled iteration. `gain` is the binary32 value read from the filter state. Each history is kept between blocks. The sketch covers the traced even-count block; it does not specify odd or partial input groups.

```c
for (n = 0; n < groups * 4; ++n)
    work[n] = gain * (float)(int16_t)pcm[n];

for (c = 0; c < 4; ++c)
    for (s = 0; s < 4; ++s) {
        h = &history[c][s];              // four binary32 values
        k = &coeff[c][s];                // b0, b1, b2, neg_a1, neg_a2
        for (n = c; n < groups * 4; n += 4) {
            float x = work[n];
            float y = k->b0*x + k->b1*h->x1 + k->b2*h->x2
                    + k->neg_a1*h->y1 + k->neg_a2*h->y2;
            h->x2 = h->x1; h->x1 = x;
            h->y2 = h->y1; h->y1 = y;
            work[n] = y;
        }
    }

for (n = 0; n < groups * 4; ++n)
    pcm[n] = sat_i16(round_nearest_ties_away(work[n]));

for (g = 0; 2*g < groups; ++g)
    for (c = 0; c < 4; ++c)
        out[4*g+c] = pcm[8*g+c];
```

- **Widen:** RAM2 call `0x002c2e74` reaches the signed-16 helper through `0x002c47d0`. At `0x0c0e1c3e..0x0c0e1c58` the helper sign-extends each halfword, converts it to binary32, multiplies by the gain and stores a four-byte scratch value.
- **Filter:** `0x0c0e1cb8..0x0c0e1cc6` divides the total sample count by the lane count and passes the interleave stride. In the strided branch at `0x0035d5f6`, the first unrolled sample starts with `(−a2)*y2` and uses four ordered float FMAs for `b2*x2`, `b1*x1`, `(−a1)*y1`, then `b0*x` at `0x0035d64e..0x0035d666`. It writes back the four history floats at `0x0035d752..0x0035d760`.
- **Quantize before selecting:** `0x0c0e1c94..0x0c0e1ca8` uses `VRINTA` (nearest, ties away), converts to a signed integer, applies `SSAT #16` and writes the halfword. In RAM2 at `0x002c2ee6..0x002c2f0c`, the source advances by eight halfwords per group and the destination by four. A 15 ms block at 32 kHz is 480 groups in this layout and yields 240 groups at 16 kHz. See [Arm's instruction reference for VRINTA](https://community.arm.com/cfs-file/__key/communityserver-discussions-components-files/471/DDI0553B_5F00_y_5F00_armv8m_5F00_arm.pdf#page=1356).

The new annotation is just the **four-byte veneer literal** at unpacked `0x016264..0x016268`: odd pointer `0x0c0e1c19` loaded at `0x002c47d2`. The coefficients were already mapped. Run `python3 -B analysis/verify_ram2_resample_recurrence.py unpacked.bin` with Capstone 5 to check the stock hash and named instruction witnesses without executing firmware.
