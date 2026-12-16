# Main FIR interpolator: phase order and history

English | [Русский](xip-assist-fir-interpolation.ru.md) · [FIR coefficient banks](xip-dsp-coefficient-banks.md) · [ANC Assist decimation](xip-assist-fir-processing.md) · [Upper SRAM FIR workers](upper-ram-audio.md)

The local float interpolator emits one burst of M words per input sample. It uses coefficient columns in reverse order within each burst. Its four-input bulk loop and one-input tail produce the same phase layout, but not every output accumulates taps in the same order. This is a reconstruction of present code; the checked ANC Assist caller still selects decimation only.

## Entry and phase order

The process wrapper branches on the descriptor direction byte at `0x0c0de1fa..0x0c0de1fe`. For a nonzero direction, the call at `0x0c0de248` reaches upper SRAM worker `0x0035df38` through the veneer at `0x0c1b6370`. The worker reads the factor byte M at state offset `0x00`, phase length L at offset `0x02`, scaled coefficient pointer at offset `0x04`, and history/work pointer at offset `0x08`. The initializer has already divided the total tap count K by M to get L.

In the bulk loop, the phase counter starts at 1 at `0x0035dfc0`. The subtraction at `0x0035dfd2` and address calculation at `0x0035dfe6` select coefficient start M−counter; the inner loop reads coefficients M words apart. Stores at `0x0035e0d2..0x0035e0fa` write that phase for four successive input samples at destination offsets 0, M, 2M and 3M, then advance the phase destination by one word. The tail uses the same descending coefficient residues at `0x0035e1e6..0x0035e1f8` and writes each result to the next output word at `0x0035e288`. If q is the output word index within the burst, its tap k uses coefficient `(M - 1 - q) + M*k`. This labels the storage order only.

For a synthetic M=3, L=2, coefficient array [1, 2, 3, 4, 5, 6] and one state window [7, 11], the output burst is [87, 69, 51]. The first result uses [3, 6] and the last uses [1, 4].

## Tap order and retained input

The four stock interpolation descriptors have phase lengths 16, 16, 16 and 24, all multiples of four. For each four-tap partial, the four-input loop's first three input positions start with tap 2 as a multiply, then fuse taps 1, 0 and 3. Its fourth position starts with tap 1, then fuses 0, 2 and 3. The single-input tail uses the latter order. Each partial is added to the running total. The relevant bulk witnesses are `0x0035e024..0x0035e082`; the tail starts its rounded multiply at `0x0035e226`, followed by the fusions at `0x0035e232`, `0x0035e240` and `0x0035e244`. A separate tap-remainder loop exists but is not needed for those stock phase lengths.

The worker appends four input words together at `0x0035df8e..0x0035dfac`, or one word for the tail at `0x0035e1c4..0x0035e1cc`. The window for input index j runs from state[j] to state[j+L−1], inclusive. Thus the last word of that window is the current input. After finishing B input words, `0x0035e2e8..0x0035e34e` copies L−1 words forward from state offset B to the start of the history buffer. It does not preserve interpolated output or K−1 words.

```c
// B input words, M output phases per input, L = K / M is a multiple of 4.
unsigned aligned = B & ~3u;
for (unsigned j = 0; j < B; ++j) {
    state[L - 1 + j] = in[j];
    bool bulk_first_three = j < aligned && (j & 3u) != 3u;
    unsigned order[4] = {1, 0, 2, 3};
    if (bulk_first_three) {
        order[0] = 2;
        order[1] = 1;
        order[2] = 0;
    }
    for (unsigned q = 0; q < M; ++q) {
        unsigned phase = M - 1 - q;
        float sum = 0.0f;
        for (unsigned k = 0; k < L; k += 4) {
            unsigned t = k + order[0];
            float p = f32(coeff[phase + M*t] * state[j + t]);
            for (unsigned n = 1; n < 4; ++n) {
                t = k + order[n];
                p = fmaf(coeff[phase + M*t], state[j + t], p);
            }
            sum = f32(sum + p);
        }
        out[j*M + q] = sum;
    }
}
for (unsigned k = 0; k < L - 1; ++k)
    state[k] = state[B + k];
```

This orders independent outputs by input index for readability. In the actual four-input loop the phase is outermost and four results are kept in registers before the strided stores. A synthetic rounding check uses contributions 0 for taps 0 and 3, `(1 + 2^-23) * (1 - 2^-23)` for tap 1, and −1 for tap 2. The first-three-input order gives `-2^-46`; the fourth-input and tail order gives zero because the first multiply rounds to 1. This is an arithmetic distinction, not a measured difference in sound.

## Evidence boundary

The known ANC Assist constructor call at `0x0c0f67f8` supplies selectors 1, 3 or 4, all direction-zero descriptors. The ordinary frame call at `0x0c0f6850` reaches the shared processor. A bounded search of direct branches in the main XIP and relocated main RAM found the shared interpolation call above but no other caller of the constructor selecting a direction-one row. This does not exclude other paths through indirect calls or establish a runtime resampling mode.

The only newly typed span is `[0x19e37c, 0x19e380)` at the veneer, containing the odd target word `0x0035df39`. The two accumulator resets in the worker use the already mapped float zero at `0x01be48`. Run `python3 -B analysis/verify_xip_assist_fir_interpolation.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_assist_fir_interpolation.py) pins the image digest, checks instructions, phase indexing, output stores, and retained-history arithmetic. No new walker roots were added and no firmware ran.
