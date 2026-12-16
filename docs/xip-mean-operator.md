# Main XIP: the MEAN voice operator

English | [Русский](xip-mean-operator.ru.md) · [Mean of squares](xip-mean-square-operator.md) · [Register-all list](init-audio-state.md#the-18-entry-list-and-the-four-entry-list)

The compiled `MEAN` operator in **1.1.0.90** averages corresponding elements across the input links and writes signed halfwords. It does not reduce rows or columns of one input as `MEAN_SQUARE` does. This describes the compiled operator and its nominal numeric path, not an observed model or call feature.

## Descriptor and constructor

The 18-entry register-all list contains the pointer at file `0x242dd8` to descriptor `0x2073e0`: ID `0x0008`, odd constructor pointer `0x0c10a9f1`, and name pointer `0x2c1ba878`. The constructor's pointer word is at file `0x2073e4`. Its code occupies `[0x0c10a9f0, 0x0c10aa4c)`; at `0x0c10aa00` it installs the run pointer `0x0c10a8cd` from file `0x0f2a4c` into instance +`0x44`. In the viewed body, it reads the first halfword C from the instance's record at +`0x20`, then asks the allocator at `0x0c106ba0` for two buffers of 4C bytes, aligned to 16. The resulting pointers go to instance +`0x24` and +`0x28`. The allocator's ordinary success path clears the allocated bytes. The constructor returns the local allocation status; the diagnostic call at `0x0c10aa40` is followed by the status load and a return.

The separately traced four-descriptor stock CP registration contains no `MEAN` descriptor. The register-all list proves the descriptor exists in this build, not that the constructor or worker ran on a device.

## Link order and memory layout

The worker occupies `[0x0c10a8cc, 0x0c10a9e4)`. It reads the halfword link count at instance +`0x12` and 20-byte entries through instance +`0x18`. For that count minus one, call the result N. The first N entries supply inputs in list order and the last is the output. The first word of each entry points to its buffer record. The data base comes from record +`0x04`; the worker adds the sum of the two entry offsets (+`0x04` and +`0x08`), multiplied by the high byte of the type halfword at record +`0x0c`. This type byte scales a base address, not the inner element stride. For the nominal route shown, the helper loads and stores contiguous signed 16-bit elements. The signed fractional field for each record is at +`0x10`. C is the element count passed to all vector helpers, separate from N.

At `0x0c10a934` a link count of one or zero branches away from vector processing. This path calls the diagnostic at `0x0c10a9dc`, then loads `0x80000010` and rejoins the return. The two diagnostic call sites do not supply a no-return witness. The normal worker returns zero.

## Elementwise average and quantization

The following model uses positive N and C and valid, representable integer scale factors. Each `f32` indicates a binary32 result. For input i let `Q[i] = 1 << (15 - frac[i])`; `Qout` uses the output fractional field. The first link's denominator is formed as an integer shift of N, before conversion to float. For every later link the worker forms the reciprocal of Q in float, then divides it by float(N). Each scaled input goes through a separate multiply. From the second input onward, the worker adds the new float vector into the running accumulator without reassociation. It does not sum raw halfwords and divide once at the end.

```c
float g0 = f32(1.0f / (float)(N * Q[0]));
for (unsigned c = 0; c < C; ++c)
    acc[c] = f32((float)in[0][c] * g0);

for (unsigned i = 1; i < N; ++i) {
    float gi = f32(f32(1.0f / (float)Q[i]) / (float)N);
    for (unsigned c = 0; c < C; ++c) {
        float term = f32((float)in[i][c] * gi);
        acc[c] = f32(acc[c] + term);
    }
}
for (unsigned c = 0; c < C; ++c) {
    float scaled = f32(acc[c] * (float)Qout);
    float biased = f32(scaled + (scaled > 0.0f ? 0.5f : -0.5f));
    out[c] = saturate_s16(truncate_s32(biased));
}
```

The first conversion call at `0x0c10a93a` and the later conversions at `0x0c10a998` reach CP slot 0 helper `0x00201c60`, which sign-extends each halfword, converts it to binary32, multiplies and stores. The add call at `0x0c10a9a4` reaches `0x00202600`, a separate binary32 add into the accumulator. The output call at `0x0c10a9c8` reaches `0x00201b44`: the sign-dependent half-unit bias, truncation and signed-16 saturation apply in both its four-element loop and its scalar tail. For exactly representable ties that bias rounds away from zero.

Examples with invented input: two links carrying [1, −1] and [2, −2], all fractional fields 15, yield [2, −2]. With three one-element links (32767, 2, −32767) and fractional fields (15, 0, 15), and output fractional field 0, the small middle term rounds away when added to the first partial sum and the stored result is 0. Processing the negative link before the small link would instead store 1. This witnesses the accumulation order; it is not an output observed on earbuds.

## Byte evidence

| Half-open unpacked range | Contents |
| --- | --- |
| `[0x0f29e4, 0x0f29f0)` | Run diagnostic pointers and return word. |
| `[0x0f2a4c, 0x0f2a58)` | Run callback pointer and constructor diagnostic pointers. |
| `[0x1a2854, 0x1a2876)` | Invalid-link-count diagnostic, including NUL. |
| `[0x1a2878, 0x1a287d)` | Operator name, including NUL. |
| `[0x2073c4, 0x2073dd)` | Two local diagnostic labels, both including NUL. |
| `[0x2073e0, 0x2073ec)` | Three descriptor words. |

The pass adds 100 documented data bytes. Shared numeric veneers are described with [ADD](xip-add-operator.md) and not counted again here. Reproduce with `python3 -B analysis/verify_xip_mean_operator.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_mean_operator.py) pins the stock image, checks the descriptor, code and numeric bridges, and models the finite examples without running firmware or reading model payloads.
