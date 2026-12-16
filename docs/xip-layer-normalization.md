# Main XIP and CP0: centered LAYER_NORM2

English | [Русский](xip-layer-normalization.ru.md) · [Compiled operator list](init-audio-state.md) · [Uncentered FEATNORM](xip-feature-normalization.md) · [Signed-halfword to float helper](xip-add-operator.md)

The compiled LAYER_NORM2 operator is not a stub. Its XIP adapter leads to a CP0 kernel that subtracts the mean before forming the row energy. This differs from FEATNORM, which normalizes with the uncentered second moment. The bounded static trace covers ordinary matching rows with representable shifts and outputs; it does not identify a live model, physical channel or device session.

## Descriptor and adapter

The descriptor at file `0x20739c` contains ID `0x0013` and constructor word `0x0c10a501` at file `0x2073a0`. The register-all list points to it at file `0x242dec`; it is not one of the separate four CP registration entries at `0x24252c`. The constructor at `0x0c10a500` installs `0x0c10a585` at instance +`0x44`. For signed-halfword input, it requests scratch of 4 × three configuration extents with alignment 16, storing the result at instance +`0x28`. The relevant call is `0x0c10a566`.

The ordinary run at `0x0c10a584` uses the first 20-byte binding for input and the last for output. It adds both binding offset words, then scales that sum by two bytes for halfwords and four for binary32 input. With signed-halfword input the path at `0x0c10a624..0x0c10a676` converts into scratch through the established CP0 helper `0x00201c60`, multiplying each value by `1/(1 << (15 - input_frac))`. The binary32 branch uses the addressed float buffer directly. Both paths below refer to the normal halfword output route.

| Value passed by adapter | Source |
| --- | --- |
| Row output scale | Signed fraction field at destination +`0x10`; the normal factor is `1 << (15 - output_frac)`. |
| Epsilon | Binary32 configuration word at +`0x08`. |
| Stored row length F | Product of configuration halfwords at +`0x00` and +`0x06`. |
| Normalization extent N | Product of configuration halfwords at +`0x00` and +`0x02`. |
| Row count | Configuration halfword at +`0x04`. |
| Affine vectors | Two pointers at +`0x04` and +`0x24` of the auxiliary record reached through instance +`0x1c`. |

At `0x0c10a61e` the adapter calls `0x0c1b55b0`, whose pointer selects CP0 entry `0x00202224`. The four configuration halfwords are passed separately on the stack; the products F and N are formed by the callee. The ordinal labels “row” and “column” describe this memory order only.

## Centered arithmetic and halfword storage

The kernel sums the first min(F, N) values in order, then divides by N. Its second pass accumulates squared differences from the mean with fused multiply-add. The F < N path at `0x00202384..0x00202394` adds the missing values' centered energy by multiplying (N−F) by the mean and fusing one more mean product into the sum. This is equivalent to zero padding in real arithmetic; the instruction order and binary32 rounding remain as written. Both branches reach the denominator computation at `0x00202398..0x002023aa`. The reciprocal is taken after the square root, not after an epsilon-free division.

The kernel writes F values in each row. It reuses the affine arrays from their bases, subtracts the row mean, multiplies by the reciprocal root, performs the fused affine step, and multiplies by the output scale. The positive branch adds 0.5 before truncation, and the other branch subtracts 0.5 before truncation. The final store is a halfword store, not a saturation operation.

```c
// F values in the stored row; N values in its normalization window.
// gamma and beta are the shared affine vectors, indexed by column.
unsigned K = min(F, N);
float sum = 0.0f;
for (unsigned j = 0; j < K; ++j)
    sum += x[j];

float mean = sum / (float)N;
float sq = 0.0f;
for (unsigned j = 0; j < K; ++j) {
    float z = x[j] - mean;
    sq = fmaf(z, z, sq);
}
if (F < N) {
    float scaled_mean = (float)(N - F) * mean;
    sq = fmaf(scaled_mean, mean, sq);
}
float inv = 1.0f / sqrtf(sq / (float)N + epsilon);
for (unsigned j = 0; j < F; ++j) {
    float normalized = (x[j] - mean) * inv;
    float scaled = fmaf(gamma[j], normalized, beta[j]) * output_scale;
    int32_t q = (int32_t)(scaled + (scaled > 0.0f ? 0.5f : -0.5f));
    out[j] = low_halfword(q);
}
```

As a synthetic two-column example, input [1, 3], F = N = 2 and epsilon 3 give mean 2, variance 1 and reciprocal root 0.5. With unit multipliers, zero addends and unit output scale, the two scaled values are [−0.5, 0.5] and the stored halfwords represent [−1, 1]. These are synthetic inputs, not model coefficients or measured output.

## Code and file evidence

| Address or half-open unpacked range | Evidence |
| --- | --- |
| `0x0c10a500..0x0c10a578` and `0x0c10a584..0x0c10a688` | Constructor and run boundaries. The diagnostic calls at `0x0c10a570` and `0x0c10a680` return to their status paths. |
| `0x00202224..0x00202600` | CP0 centered kernel and its internal zero literal; the normal return is at `0x002024ae`. |
| `0x0f2578..0x0f2584` | Constructor's run pointer, diagnostic pointer and status word. |
| `0x19d5bc..0x19d5c0` | Normalization veneer target `0x00202225` (odd Thumb pointer). |
| `0x01f710..0x01f714` | Binary32 accumulator zero at `0x002025e8`. |

These three data ranges add 20 bytes. The descriptor, its name, the list pointer and the signed-halfword converter's veneer are existing evidence. Run `python3 -B analysis/verify_xip_layer_normalization.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_layer_normalization.py) reads pinned code and data and checks the synthetic row without executing firmware.
