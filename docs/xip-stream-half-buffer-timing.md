# Local stream half-buffer timing

English | [Русский](xip-stream-half-buffer-timing.ru.md) · [Local stream lifecycle](stream-lifecycle.md) · [Prompt half-buffer callback](xip-prompt-sample-worker.md) · [RAM1 timebase](ram1-audio.md)

Stock **1.1.0.90** computes a software period for a local PCM half-buffer from the configured size, sample width, lane count and rate. A later branch compares the local counter difference with **twice** the stored period. The values below come from static code and finite host examples, not measured callback intervals.

## Groups and rounded duration

The setup paths at `0x0c1a46e0` and `0x0c1a4b88` reach the same routine `0x0c1a426c`. The latter call follows a configuration copy into the stream record at +`0x18`. The timing routine reads rate, lanes, width and total DMA bytes from record +`0x1c`, +`0x24`, +`0x25` and +`0x38`. Width 24 or 32 selects four storage bytes; ordinary width 16 selects two. The integer divisions at `0x0c1a42a6..0x0c1a42ac` act on **half** of the DMA byte count, then divide by storage width and then lanes.

The usual denominator is the binary32 rate divided by 1000. Selector `0x0f` instead injects a denominator of 8 at `0x0c1a42f6`; this alone does not identify a configured rate. Selector `0x10` clears the timing-enable byte at record +`0x0d` and returns without writing the period. For the ordinary positive cases below, `RN32` denotes a single binary32 rounding.

```text
groups = ((dma_bytes >> 1) / storage_bytes) / lanes  # unsigned integer divisions
numerator = RN32(RN32(groups) * 1000)
denominator = RN32(RN32(rate) / 1000)
T = trunc_u32(RN32(RN32(numerator / denominator) + 0.5))
clock = saved_reference >> 2
F = ((clock >> 5) * 0x0a7c5ac5) >> 39
period = (low32(T * F) * 0xcccccccd) >> 35
```

The rounding at `0x0c1a42c4..0x0c1a42cc` happens before integer scaling. The call at `0x0c1a42d4` reaches the [previously mapped clock getter](ram1-audio.md) via `0x0c1b5c20`. Its initialized reference 24,000,000 gives 6,000,000 after the shift; the word is read from RAM, not measured here. With that input the first multiply-high and shift give F=60. The second multiply-high and shift divide the truncated 32-bit product by ten. The resulting word is stored at stream record +4 at `0x0c1a42ee`.

| Synthetic 2,048-byte DMA setup | Sample groups in half | Rounded T | Stored period | Twice the period |
| --- | ---: | ---: | ---: | ---: |
| 16,000 Hz, mono, width 24 | 256 | 16,000 | 96,000 | 192,000 |
| 16,000 Hz, mono, width 16 | 512 | 32,000 | 192,000 | 384,000 |
| 48,000 Hz, two lanes, width 24 | 128 | 2,667 | 16,002 | 32,004 |

The last row distinguishes rounding from truncating the duration before scaling: truncation would give 15,996 rather than 16,002.

## What the local comparison actually uses

The enabled branch checks record byte +`0x0d` at `0x0c1a58c8`, then gets a local counter value via `0x0c1a5a3a`. On the branch where the saved marker matches, code at `0x0c1a5aac..0x0c1a5abe` subtracts the preceding counter in +8 and compares the difference **unsigned** with record +4 shifted left one. The branch takes equality as well as larger differences. For the first synthetic configuration, differences 191,999, 192,000 and 192,001 give false, true and true for this comparison. The subsequent scheduler and hardware effects are not inferred.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x18c308,0x18c314)` | Binary32 1,000 and the two unsigned multiply-high constants. |
| `[0x19dc2c,0x19dc30)` | Thumb destination of the already known RAM1 clock getter. |

The [checker](../analysis/verify_xip_stream_half_buffer_timing.py) pins the stock image, instruction and clock boundaries, 16 newly typed data bytes and the finite host cases. No new walker roots or device execution.

```sh
python3 -B analysis/verify_xip_stream_half_buffer_timing.py unpacked.bin
```
