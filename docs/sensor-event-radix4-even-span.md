# Sensor event FFT: the radix-4 even-span boundary

English | [Русский](sensor-event-radix4-even-span.ru.md) · [Event FFT stages](sensor-event-fft-plan.md) · [Packed power calculation](sensor-event-window-power.md) · [Separate complex radix-8 path](sensor-complex-fft-radix8-butterfly.md)

The Sensor event transform in **1.1.0.90** has a special four-word calculation at the interior boundary of each even-length radix-4 group. It uses two stored constants of opposite sign rather than loading a generated twiddle for this calculation. Its rounded products are not fused into the final additions. The boundary calculation is distinct from the twiddle loop for the other interior positions.

## Ordinary stage sizes and exact word positions

Both radix-4 calls in the mixed-radix driver, at `0x004cdba0` and `0x004cdbee`, reach `0x004cdf74`. Here L is the within-group length, G the number of groups, and P=L×G. The branch at `0x004ce3ee` skips this calculation for L=1. At `0x004ce5c0..0x004ce5e4` the parity test excludes odd L, then positive G is split into four-group chunks and leftover groups. For the [known event plan](sensor-event-fft-plan.md#reverse-stage-order-and-one-real-butterfly):

| Stage | L | G | Path for this boundary |
|---:|---:|---:|---|
| 1 | 1 | 64 | Skipped |
| 2 | 4 | 16 | Four chunks, each containing four groups |
| 3 | 16 | 4 | One chunk containing four groups |
| 4 | 64 | 1 | One scalar group |

The arithmetic at `0x004ce5cc..0x004ce5d8` prepares indices based on L−1, P and 2P. The offset setup starting at `0x004ce5fc` and the scalar paths starting at `0x004ce8f8` use the following source and destination geometry for group g:

```text
i = (g+1)*L - 1
A, B, C, D = src[i], src[i+P], src[i+2*P], src[i+3*P]
j = 4*g*L + L - 1
pair1 -> dst[j], dst[j+1]
pair2 -> dst[j+2*L], dst[j+2*L+1]
```

For L=4 and g=1 the source indices are 7, 71, 135 and 199, and the destination indices are 19, 20, 27 and 28. For the last stage, L=64 and g=0, those sets are **63, 127, 191, 255** and **63, 64, 191, 192**. These are word locations in the stage buffers, not four consecutive frequency bins or the entire packed output.

## The signed calculation and its rounding

The grouped code at `0x004ce748..0x004ce7ac` takes the difference B−D, multiplies by +k, and adds or subtracts the product from A. It separately takes the sum B+D and multiplies by −k. The second word in each pair then combines that product with C in opposite ways. The scalar code at `0x004ce900..0x004ce96e` preserves this same operand order.

```text
k = from_word32(0x3f3504f3)
d = R32(R32(B-D) * k)
s = R32(R32(B+D) * -k)
pair1 = [R32(A+d), R32(s-C)]
pair2 = [R32(A-d), R32(C+s)]
```

For synthetic A, B, C, D = 1, 2, 4, 8 the words in store-position order are `0xc04f876c`, `0xc1312318`, `0x40a7c3b6`, `0xc0448c60`. For A=B=0.0625, C=0 and D=0.5 the first word is `0xbe7cc8aa`; replacing just its final multiply/add by one FMA would give `0xbe7cc8a9`. These results check this boundary arithmetic, not a reconstruction of every output sample or a measurement.

## Checked file span

The half-open range `[0x1f6280,0x1f6288)` holds `0xbf3504f3` followed by `0x3f3504f3`. Both values are loaded at `0x004ce716/0x004ce71a` in the grouped path and again at `0x004ce94a/0x004ce908` in the scalar path. This adds **8 typed bytes** without adding a code entry. The [offline checker](../analysis/verify_sensor_event_radix4_even_span.py) verifies the four loads, stage operands and finite fixtures against the pinned image without running firmware.
