# Sensor hub: event and AEC workspace tables and sizes

[Русский](sensor-event-aec-workspaces.ru.md) · [Capture constructors](sensor-callbacks.md#three-different-allocation-tables) · [Sensor AEC processing](sensor-aec.md) · [Event overlap and FFT](sensor-frame-processing.md)

The event detector and acoustic echo cancellation (AEC) setup in stock 1.1.0.90 pass separate three-method tables. This note verifies the exact table bytes, buffer sizing and initial values along their nominal local paths. Numbers are **requested bytes**, not measured allocations, heap usage or evidence that these paths ran on a device.

See also: [Sensor event FFT plan and generated twiddles](sensor-event-fft-plan.md).

See also: [Sensor echo cancellation: input scales and output rounding](sensor-aec-capture-numeric-contract.md).

## Separate method tables and ordinary call use

At `0x0054a058`, the event setup loads table address `0x203069e8` and passes it to `0x004c87cc` in r3. At `0x00549a50`, the AEC getter returns table address `0x20306a00`; the caller passes it in r2 to `0x0054a8c0` at `0x0054a03a`. In each case the constructor retains that table at object +0.

| Slot | Ordinary operation | Event table stored pointer | AEC table stored pointer |
| --- | --- | --- | --- |
| +0 | Request one byte count and clear the returned bytes. | `0x00549811` | `0x00549985` |
| +4 | Multiply count and width, request that byte count, then clear the same byte count. | `0x005497f1` | `0x00549965` |
| +8 | Release the supplied object through that table's local handle. | `0x005497a1` | `0x00549915` |

The event request and release wrappers read the handle at `0x20313360`; the AEC wrappers read `0x20313364`. Both release wrappers pass the supplied pointer to the same lower helper, but the handle slots are distinct. The event constructor directly uses +4 at `0x004c87fe`; for its FFT setup it passes +0 at `0x004c8a52`. The traced AEC setup uses +0 at `0x0054a8ea` and does not demonstrate a call to its +4 slot. Both teardowns use +8, for example at `0x004c8c0c` and `0x0054a998`. The table therefore records the AEC +4 method without assuming it executes on this path.

## Event: 120-sample hop and 256-point workspace

For nominal input 32,000/240, the event constructor keeps the input rate and frame count and sets the internal rate to 16,000 and hop H to 120. It takes N = 2 × round_up_to_power_of_two(H) = **256** at `0x004c881e..0x004c882c`. With different input and internal rates the four downsampled-lane buffers each hold H words. Three separate analysis groups, assigned consecutively within E at +0x60..+0x80, each get **N−H** retained words, **N** transform words and **N/2+1** power words. These are counts of binary32 words in local buffers; the 129 powers include both endpoints and do not make a 129-point transform.

| Event object fields | Normal dimensions | Requested bytes |
| --- | --- | ---: |
| E itself | 1 × 252 | 252 |
| +0xf4 | N words, from `0x004c882e..0x004c8846` | 1,024 |
| +0x30, +0x34, +0x38, +0x3c | 4 × H words | 1,920 |
| +0x50 | N window words | 1,024 |
| +0x60..+0x80 | 3 × (136 history + 256 transform + 129 power) words | 6,252 |

Those direct requests total **10,472 bytes**. The mixed-radix descriptor reached via `0x00557818` uses the event table's +0 callback for 12 bytes, followed by `0x004cdc84` requesting **12N** bytes and a separate **128** bytes. This adds 3,212 bytes, for **13,684 bytes across the items above**. The nested detector and resampler objects are outside that subtotal. At teardown, the history/transform/power buffers are released individually, and the four downsampled buffers are released on the unequal-rate branch.

## AEC: 240-sample hop and 512-point workspace

The nominal AEC call supplies H=240, one partition P=1, and zero option bytes to core `0x0054ba68`. The same power-of-two helper gives N=512 and L=N−H=272. The outer object at `0x0054a8c0` requests 24 bytes and three H-word arrays, or **2,904 bytes**. The inner core's request sequence using that same +0 callback is separate:

| AEC core object fields | Normal dimensions | Requested bytes |
| --- | --- | ---: |
| A itself | 1 × 164 | 164 |
| +0x24, +0x28 | 2 × L words | 2,176 |
| +0x2c | H words | 960 |
| +0x30, +0x34, +0x38, +0x9c, +0xa0 | 5 × N words | 10,240 |
| +0x3c, +0x40 | 2 × P × N words | 4,096 |
| +0x44, +0x48 | 2 × (N/2+1) words | 2,056 |
| +0x88 | P words | 4 |
| +0x98, through `0x0054f394` | 44-byte FFT object and two N-word arrays | 4,140 |

The optional additional arrays at `0x0054bb2c..0x0054bb92` are skipped with option A+5 zero. The core subtotal is **23,836 bytes**, or **26,740 bytes together with the outer wrapper**. The dimension 512 is a size of the inner AEC transform and does not equal the event detector's size of 256. The cleanup path at `0x0054c0f8` releases the core arrays before the outer teardown releases its three frame arrays and the wrapper.

Cleared storage does not mean all state stays zero. At `0x0054bc60..0x0054bc98` the core writes binary32 1 to all 257 words of A+0x48. The loop at `0x0054c0b0..0x0054c0e8` writes 10 to the 257 reference power words at A+0x44. For P=1, the initial A+0x88 word 0.7 is multiplied by the binary32 factor 0.8 and divided by the saved 0.7 at `0x0054be46..0x0054be5c`. With separate binary32 rounding the stored single-partition weight is `0x3f4ccccd`, about 0.8. The two retained histories still start at zero. These are constructor seeds, not measured powers or actual cancellation levels.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x1d264c,0x1d2650)`, `[0x1d2684,0x1d2688)` | Separate event release and request references to its handle slot. |
| `[0x1d27c0,0x1d27c4)`, `[0x1d27f8,0x1d27fc)` | Separate AEC release and request references to its handle slot. |
| `[0x1d28f4,0x1d28f8)`, `[0x1d2fa4,0x1d2fa8)` | AEC getter and event constructor's table operands. |
| `[0x1d4f94,0x1d4f98)` | Binary32 multiplier for the AEC partition-weight initialization. |
| `[0x1e7548,0x1e7554)`, `[0x1e7560,0x1e756c)` | Exact three-word event and AEC tables. |

The nine spans cover **52 new data bytes** and no new code entry roots. Run `python3 -B analysis/verify_sensor_event_aec_workspaces.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_sensor_event_aec_workspaces.py) verifies the exact bytes, pinned instruction witnesses and nominal arithmetic without executing firmware.
