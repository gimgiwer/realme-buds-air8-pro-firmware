# Sensor event FFT: the generated 256-point radix-4 plan

[Русский](sensor-event-fft-plan.ru.md) · [Event workspace](sensor-event-aec-workspaces.md) · [Window and spectral history](sensor-frame-processing.md) · [Stored factor search order](sensor5-data.md#fft-factor-order)

The ordinary event path in stock 1.1.0.90 generates its own 256-point real-transform plan. It does not use the already stored FFT coefficient arrays as the twiddles in this plan. The four radix-4 stages and each coefficient row below follow from the constructor and worker instructions. These are static code and arithmetic checks, not firmware execution.

See also: [Sensor window power and reference level](sensor-event-window-power.md).

See also: [Sensor FFT: the even-length boundary in radix 4](sensor-event-radix4-even-span.md).

## Descriptor and forward twiddle generation

The event constructor supplies N=256 from E+0x40 at `0x004c8a50..0x004c8a54` to `0x00557818`, which calls `0x004cdc84`. The latter keeps a buffer W of **3N binary32 words** and a separate **128-byte factor record**. In the nominal branch, the first candidate from the existing factor search order is **4**. Dividing the remaining length repeatedly gives **256→64→16→4→1**. The four stores at `0x004cdd90/0x004cdda6/0x004cddba/0x004cdd78` put **[4, 4, 4, 4]** in the factor record starting at +8. The record's first two words become **(256, 4)** at `0x004cde40/0x004cde44`.

The first N words of W are available as the worker's temporary data area. Let T = W+4N in **bytes** be the twiddle base. The builder starts there at `0x004cde60..0x004cde7c` and iterates over the first **three** stored factors. For each, the previous product S starts at 1 and is multiplied by 4 for the next group. Row length is L=N/(4S), in binary32 words. The three rows within a group are indexed by j=1, 2, 3. In each row, k runs from 1 to L/2−1. The builder forms a positive angle from **j·S**, the stored binary32 approximation to 2π, k and 1/N. It promotes that result for the cosine and sine helpers reached at `0x004cdf04` and `0x004cdf1c`, then stores their binary32 results in **cosine, sine** order at `0x004cdf18/0x004cdf2e`.

| S | Words per row L | First row offset from T (words) | Pairs written per row |
| ---: | ---: | ---: | ---: |
| 1 | 64 | 0 | 31 |
| 4 | 16 | 192 | 7 |
| 16 | 4 | 240 | 1 |

The row-to-row increment is L words at `0x004cdf3c..0x004cdf40`. The angle loop writes **117 pairs** in nine rows. Its final two words in each row are **not written by this generator**; the fourth stored factor has no generated twiddle row. The additional space in the allocation is not counted as generated coefficients. For example, S=1, j=2, k=16 stores an ideal (cos(π/4), sin(π/4)) pair at offsets **94 and 95** from T, with the input angle formed in binary32. The 117 pairs describe runtime writes, not bytes of a stored table.

## Reverse stage order and one real butterfly

The event transform wrapper normalizes its input by 1/N at `0x004cda28`, then branches to the mixed-radix worker at `0x004cdb18`. That worker loads the recorded factor count and reads factors **backwards** at `0x004cdb64`. It divides the current group count by the factor and subtracts three row lengths from the twiddle cursor for each radix-4 stage.

| Execution order | Within-group length L | Number of groups | Twiddle base offset from T (words) |
| ---: | ---: | ---: | --- |
| 1 | 1 | 64 | 252, cursor only; this stage does not read a row. |
| 2 | 4 | 16 | 240 |
| 3 | 16 | 4 | 192 |
| 4 | 64 | 1 | 0 |

For L=1 the radix-4 kernel at `0x004cdf74` reads four real inputs at offsets **g, g+64, g+128 and g+192** in words for group g. In its first group, the add/subtract stores at `0x004ce0ae..0x004ce0fa` compute the four-word intermediate shown below. This is not the final spectrum at four adjacent bins.

```text
p = round(a + c)
q = round(b + d)
Y[4*g + 0] = round(p + q)
Y[4*g + 1] = round(a - c)
Y[4*g + 2] = round(d - b)
Y[4*g + 3] = round(p - q)
```

For synthetic a,b,c,d = 1,2,4,8 the first intermediate group is **15, −3, 6, −5**, with no twiddle multiplications. Later even-L branches do use the generated pairs. For example, `0x004ce468..0x004ce49c` computes the pair of intermediates **cos·real + sin·imag** and **sin·real − cos·imag** with separately rounded products. This term ordering does not by itself identify the final packed-spectrum layout. The radix-4 stage alternates between the requested result buffer and the first N words of W; after the fourth stage the result is in the requested buffer. The earlier [event window path](sensor-frame-processing.md#the-next-frame-retains-raw-samples) scales the packed result by N, balancing the explicit input factor in ideal arithmetic, not guaranteeing bitwise equality after rounding.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x1f5754,0x1f575c)` | Binary32 2π (`0x40c90fdb`) and zero, directly loaded at `0x004cde68/0x004cde70` for twiddle generation. |

These **8 new data bytes** are the stored constants, not the generated plan or twiddle rows. This pass adds no code entry roots. Run `python3 -B analysis/verify_sensor_event_fft_plan.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_sensor_event_fft_plan.py) checks the pinned byte witnesses, stage and row arithmetic and small finite examples without running the firmware.
