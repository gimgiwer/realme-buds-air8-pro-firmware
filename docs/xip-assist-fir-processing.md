# XIP: ANC Assist FIR processing and history

English | [Русский](xip-assist-fir-processing.ru.md) · [Resampler coefficient banks](xip-dsp-coefficient-banks.md) · [Upper SRAM FIR workers](upper-ram-audio.md)

The local ANC Assist PCM path can compact five scratch lanes in place. The decimator stages each input block, emits fewer words into the front of the same lane, then keeps the exact input history needed for the next block. This is a static path through the stock image, not a recording or a physical microphone assignment.

See also: [FIR interpolation phases and history](xip-assist-fir-interpolation.md).

## Frame handoff and layout

At `0x0c0f6548..0x0c0f6554`, the caller shifts an incoming byte count right by two and divides by the configured word at `0x200ca840`, producing the per-lane input count. In the evidenced branch, the rate word `0x200ca858` is compared with 32,000 at `0x0c0f657c`, and the alternate-path word `0x200ca848` must be zero at `0x0c0f6588..0x0c0f658e`. The call at `0x0c0f6598` passes scratch base `0x200e3890`, a 720-word lane stride and that input count. The 16,000 branch skips that call. The other branches are not reconstructed here.

The wrapper at `0x0c0f6834` walks five pointer words at `0x200f0f1c`. When the current pointer is non-null, it calls `0x0c0de1a8` with that state, the input count, and identical input and output base pointers. The base advances by 720 words even if the pointer was null, so the wrapper does not collapse the five lane positions. Both wrappers return zero on their ordinary exits; zero is not a sample count.

For the evidenced caller, the high-word multiply at `0x0c0f656c..0x0c0f6574` divides the per-lane input count by 120 with truncation. After the resampler call, the routine reloads the rate and derives a divisor with the signed high-word multiply at `0x0c0f659c..0x0c0f65a8`. At an unchanged rate word of 32,000, it divides the frame count by two. The later frame loop loads a 120-word unit at `0x0c0f65ca`. For example, 240 input words at the checked 2:1 setting make 120 output words per enabled lane and one whole frame for that loop. This does not establish how often the branch runs.

## Block stride and FIR history

The processing wrapper checks that the input count is divisible by the configured block length B at `0x0c0de1ae..0x0c0de1be`. For each block and lane it copies B consecutive input words to scratch at `0x0c0de1d4..0x0c0de1f8`. The source expression is `input + block*B*lanes`: the lane loop reuses that same contiguous B-word input segment even when the local lane count is greater than one. It does not deinterleave the input. The output store at `0x0c0de216..0x0c0de228` uses `output + block*O*lanes + emitted*lanes + lane`, where O is the configured number of output words per lane. On the observed ANC Assist path the constructor sets the local lane count to 1; the outer wrapper supplies the five independent lane positions. In this case the input block is fully staged before the shorter output can overwrite its start.

For the three linked decimation banks, K (the tap count) is divisible by four. The worker at `0x0035d7a0` appends M new samples for each output, where M is the factor, and uses the next K-word state window. That window ends at staged input index `j*M` for output index j, the first of the M newly appended words. It splits B/M outputs into groups of four and a tail of zero to three. Both output paths multiply the second tap in each four-tap group first, then fuse the first, third and fourth products into that partial, and add the partial to the running total. This order differs from one sequential FMA per tap. At `0x0035da48..0x0035daa8`, the worker copies K−1 input-state words from the window cursor after the last output back to state offset zero for the next block. The source begins at state offset B when B is divisible by M, not at the last output position in the lane buffer.

```c
// K is a multiple of four; B is a positive multiple of M.
for (unsigned j = 0; j < B / M; ++j) {
    for (unsigned m = 0; m < M; ++m)
        state[K - 1 + j*M + m] = staged[j*M + m];
    unsigned w = j * M;
    float sum = 0.0f;
    for (unsigned k = 0; k < K; k += 4) {
        float p = f32(coeff[k + 1] * state[w + k + 1]);
        p = fmaf(coeff[k], state[w + k], p);
        p = fmaf(coeff[k + 2], state[w + k + 2], p);
        p = fmaf(coeff[k + 3], state[w + k + 3], p);
        sum = f32(sum + p);
    }
    out[j] = sum;
}
for (unsigned k = 0; k < K - 1; ++k)
    state[k] = state[B + k];
```

The pseudocode groups one output at a time; the bulk loop stages four sets of input samples together. Both forms use the same windows and per-output operation order. A synthetic four-tap case distinguishes the rounding: with `coeff[0] = 1 + 2^-23`, `state[0] = 1 - 2^-23`, `coeff[1] = 1`, `state[1] = -1`, and other products zero, the checked order gives `-2^-46`. Multiplying tap zero first and rounding before adding the second contribution gives zero.

## Checked file spans

| Half-open unpacked range | Content and use |
| --- | --- |
| `[0x0de6fc, 0x0de70c)` | Configured input-count divisor pointer, reciprocal word for 120, scratch base pointer, and rate-divisor reciprocal word. |
| `[0x0de71c, 0x0de724)` | Rate and alternate-path word pointers used by the frame handoff. |
| `[0x0de860, 0x0de864)` | Pointer to the five state positions read by the PCM wrapper. |
| `[0x19dfac, 0x19dfb0)` | Odd target word from the decimation veneer at `0x0c1b5fa0`. |

Run `python3 -B analysis/verify_xip_assist_fir_processing.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_assist_fir_processing.py) verifies the pinned image, literal references, block and history flows, and separate arithmetic examples. This adds 32 typed bytes and no walker roots; no firmware ran.
