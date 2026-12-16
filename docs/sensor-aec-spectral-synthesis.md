# Sensor AEC: packed spectral synthesis and accumulation

English | [Русский](sensor-aec-spectral-synthesis.ru.md) · [Shared AEC core](sensor-aec.md) · [Inverse layout](sensor-aec-tap-extraction.md)

The local echo canceller's synthesis call builds a packed prediction spectrum from reference and weight buffers immediately before inverse transformation. Its rounding order is not the same as computing a complex product and then adding both components to an accumulator. This report uses only ordinary local buffers and synthetic finite inputs. It does not inspect a model payload or measure echo cancellation.

See also: [Sensor echo cancellation: when the weights change](sensor-aec-weight-update-order.md).

## Which buffers reach synthesis

The processing core saves the partition count P from A+0x14 and real-transform length N from A+0x18 at `0x0054d12e..0x0054d144`. At `0x0054dbe2` it retrieves the spectral output scratch from A+0xa0; the pointer was saved from the paired load at `0x0054d14e`. In the observed P=1 path, `0x0054dcbc..0x0054dcca` copies 4N bytes from the current reference spectrum at A+0x34 to its one-partition bank at A+0x3c. The weight bank at A+0x40 has already been updated by the preceding helper.

The caller then clears exactly 4N bytes of the spectral scratch at `0x0054dcce..0x0054dcd2`. Call `0x0054dce0` supplies N, P, the two bank pointers, and the same scratch pointer as its fifth argument to `0x0054cb90`. Its returned effect is the updated scratch contents, not a PCM block. Call `0x0054dcee` reads that spectrum using the context at A+0x98 and writes the time-domain prediction to the separate buffer at A+0x9c. The [inverse layout](sensor-aec-tap-extraction.md) explains the rearrangement of packed words.

## Exact binary32 ordering

Each iteration at `0x0054cc20` starts with bank offset p×N in **words**. The output is always the same N-word accumulator; `0x0054cc16/0x0054cc1a` advance the bank pointers by 4N bytes for the next partition. The two real endpoints at indices 0 and N−1 use one independently rounded multiplication followed by addition to their old output words. The endpoint operations are visible at `0x0054cc38..0x0054cc4c` and `0x0054cbfc..0x0054cc12`.

For even N=512, each partition contains 255 interior complex pairs. At `0x0054cbb4..0x0054cbc4` the loop selects 252 pairs for 63 groups of four and leaves three scalar pairs. Each group advances eight packed words. The scalar tail writes pair starts 505, 507 and 509; Nyquist stays at word 511. The first grouped arithmetic is at `0x0054cc74..0x0054ccc2` and the first tail arithmetic at `0x0054cde8..0x0054ce2a`. All seven instruction sequences have the same ordering for their respective real and imaginary components.

```text
for each partition p in increasing order:
    for k in (0, N-1):
        out[k] = R(out[k] + R(X[p*N+k] * H[p*N+k]))
    for k in 1,3,...,N-3:
        (ar, ai) = X[p*N+k : p*N+k+2]
        (br, bi) = H[p*N+k : p*N+k+2]
        out[k]   = R(R(out[k] + R(ar*br)) - R(ai*bi))
        out[k+1] = R(R(R(ar*bi) + R(ai*br)) + out[k+1])
```

The pseudocode groups the scalar endpoint updates together because they address separate words; the machine processes DC, then interior pairs, then Nyquist. R is independent rounding to nearest binary32, ties to even, in the software model. In particular, real adds its old value **before** subtracting the second product; imaginary adds its old value **after** summing the cross-products. The multiply and add instructions shown here are not fused. There is no conjugation in this synthesis helper.

## Synthetic partition comparison

In this fixture N=512 and all unspecified words are zero. Give partition 0 DC operands 2 and 3, Nyquist operands −2 and 5, interior bin 1 inputs (1,0) and (1,0), and bin 255 inputs (1,0) and (1,−2²⁴). For the separate synthetic partition 1 use DC operands −4 and 0.5, Nyquist operands 6 and 0.25, bin 1 inputs (4096,4096) and (4096,4096), and bin 255 inputs (1,1) and (1,2²⁴).

| Output location | Partition 0 only | Both partitions |
| --- | --- | --- |
| DC | `0x40c00000` | `0x40800000` |
| Bin 1 real | `0x3f800000` | `0x00000000` |
| Bin 1 imaginary | `0x00000000` | `0x4c000000` |
| Bin 255 real | `0x3f800000` | `0xcb7ffffe` |
| Bin 255 imaginary | `0xcb800000` | `0x00000000` |
| Nyquist | `0xc1200000` | `0xc1080000` |

If bin 1's real component were first rounded as a standalone product difference and then added to its old value, it would return 1, not 0. If bin 255's imaginary component instead added the old value to the first cross-product, then added the second, it too would return 1, not 0. The comparison uses synthetic partitions to distinguish operation orders. The checked stock callers configure one partition, not two.

## Verification

The [verifier](../analysis/verify_sensor_aec_spectral_synthesis.py) checks the pinned image, the caller's buffer provenance, the ordinary loops and the finite fixtures. This pass adds no byte spans or code roots to the map. No firmware was executed.
