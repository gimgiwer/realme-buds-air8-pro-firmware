# Sensor real forward FFT: native and endpoint-last packing

[Русская версия](sensor-real-fft-forward-layout.ru.md)

The local real forward wrapper `0x0054f410` in 1.1.0.90 copies its input into work space and can expose one of two packed output layouts. The observed 512-point [AEC path](sensor-aec.md) selects the endpoint-last layout to match its [inverse wrapper](sensor-aec-tap-extraction.md). The compiled 128-, 256- and 512-length initializers below belong to this transform family; this does not put the separately traced 256-point [event FFT](sensor-event-fft-plan.md) on the same path.

See also: [Sensor real FFT: paired interior bins](sensor-real-fft-interior-pairs.md).

## Three compiled initializer branches

The size selector `0x00541094` tests 256, 512 and 128 by equality. Each branch loads an odd Thumb pointer and tail-branches to the corresponding initializer. The initializer sets the half-size complex length and the real transform length, copies the complex descriptor's coefficient pointer, permutation pointer and halfword count, then installs the real split table. The tables themselves are [already mapped](sensor-tables.md).

| Real N | Complex M | Branch pointer load | Initializer code address | Complex descriptor | Real split table |
|---:|---:|---|---|---|---|
| 128 | 64 | `0x005410ae` | `0x00540134` | `0x2030077c`; 56 permutation halfwords | `0x2030158c` |
| 256 | 128 | `0x005410b2` | `0x005400c4` | `0x2030075c`; 208 permutation halfwords | `0x2030178c` |
| 512 | 256 | `0x005410aa` | `0x005400fc` | `0x2030076c`; 440 permutation halfwords | `0x20301b8c` |

For each selected size, the half-size kernel uses N source words arranged as M pairs of adjacent real samples. The four order/count fields of this helper are not an application DSP configuration or a record of what is active.

## Source and destination layout

The transform object supplies N from `+0x24`, a work pointer from `+4` and the format flag from `+0x28`. The copy at `0x0054f42e` stages all N source words into that work array. A zero format flag leaves the caller's destination selected as the native output. A nonzero flag chooses the separate intermediate output at object `+8` (`0x0054f41e..0x0054f428`). Both call the same real worker at `0x0054f43c` with its distinct **forward** selector 0. The worker applies the complex transform and permutation and reaches the split kernel at `0x00540e64`; it does not take the inverse wrapper's final complex normalization.

The split kernel forms the two real endpoints from the transformed complex bin zero. Write Re0 and Im0 for those two inputs. The operations at `0x00540e66..0x00540e8a` double Im0, use fused add and negated subtract with 2×Re0, then multiply each result by 0.5. In real arithmetic the two endpoint values are **Re0+Im0** and **Re0−Im0**; the actual operation order need not match computing those two expressions as single rounded sums for every finite input. The output stores at `0x00540e94/0x00540e98` are positions 0 and 1, respectively. All other bins occupy ordered real/imaginary pairs.

The zero-format wrapper returns this native layout without another copy at `0x0054f440..0x0054f446`. The nonzero-format wrapper copies the first word as DC at `0x0054f454`, moves the N−2 interior words one index earlier at `0x0054f486..0x0054f4c8`, and puts Nyquist in the final word (`0x0054f472` or `0x0054f4d6`). For these sizes the interior loop has two tail words; the moves do not change their bit patterns.

```text
native       = [DC, Nyquist, Re1, Im1, ..., Re(M-1), Im(M-1)]
endpointLast = [DC, Re1, Im1, ..., Re(M-1), Im(M-1), Nyquist]
```

As a synthetic real input, repeating (2,1) gives complex bin zero with real part 2M and imaginary part M and all other ideal bins zero. For N=512 the split therefore gives DC=768 and Nyquist=256. With flag 0 the two values are the first two words; with flag 1 they are the first and last. This example checks the endpoint order and ideal normalization, not every rounding step or a measured signal. The inverse repack restores the native order before synthesis; room for both orders does not prove that the observed AEC caller uses flag 0.

## Checked file spans

| Unpacked range | Bytes | Direct reader and meaning |
|---|---:|---|
| `[0x1c8f94,0x1c8f98)` | 4 | `0x005400d0` reads the 256 branch's complex descriptor pointer. |
| `[0x1c8f98,0x1c8f9c)` | 4 | `0x005400e4` reads the 256 branch's real split pointer. |
| `[0x1c9000,0x1c9004)` | 4 | `0x0054013e` reads the 128 branch's complex descriptor pointer. |
| `[0x1c9004,0x1c9008)` | 4 | `0x00540152` reads the 128 branch's real split pointer. |
| `[0x1c9f5c,0x1c9f60)` | 4 | `0x005410ae` loads odd pointer `0x00540135`. |
| `[0x1c9f60,0x1c9f64)` | 4 | `0x005410b2` loads odd pointer `0x005400c5`. |

These six operands add 24 data bytes. The pointer for the 512 branch and its two table pointers were already mapped by the [inverse trace](sensor-aec-tap-extraction.md). The verified 128 initializer root adds 44 Thumb-candidate bytes at `[0x1c8fd4,0x1c9000)`; the 256 initializer code was already classified as a candidate. The [offline checker](../analysis/verify_sensor_real_fft_forward_layout.py) pins the three branch pointers, table metadata, forward wrapper instructions and ordinary endpoint fixtures without executing target code.
