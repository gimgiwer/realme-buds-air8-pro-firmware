# Main RAM2 and Sensor: four mirrored IIR resampler presets

English | [Русский](ram2-mirrored-iir-resampler-presets.ru.md) · [Main stored coefficients](ram2-tail.md#iir-ratio-selection-and-four-coefficient-records) · [Main decimator recurrence](ram2-resample-recurrence.md) · [Sensor constructor and presets](sensor0-numeric-math.md) · [Sensor ideal response](sensor-resampler-response.md)

Stock **1.1.0.90** contains byte-identical copies of the four IIR resampler presets in Main RAM2 and Sensor data. Each pair matches over the whole repeated **492-byte** extent. The same 19 active second-order sections therefore give the same ideal coefficient response at an equal normalized frequency. This comparison does not imply identical finite runtime arithmetic, input rates, sample dropping or expansion order.

## Independent references and repeated extents

The two Main factories at `0x0c1b452c` and `0x0c1b46a0` both pass coefficient pointers to `0x0c1b48d4`. Its call at `0x0c1b492a` passes the preserved pointer to the Main filter initializer. Separately, the Sensor factory builds its own coefficient addresses using immediate halves and passes them through `0x0055745c` to the Sensor filter initializer at `0x005574f4`. These are separate pointers to equal bytes, not a shared RAM allocation.

| Factor | Main factory pointer loads | Sensor address low-half witness | Main file range | Sensor file range | Active sections |
| ---: | --- | --- | --- | --- | ---: |
| 2 | `0x0c1b458a` / `0x0c1b4700` | `0x005575f4` | `[0x016cbc,0x016ea8)` | `[0x1fb748,0x1fb934)` | 4 |
| 3 | `0x0c1b45ac` / `0x0c1b4726` | `0x0055768c` | `[0x016ea8,0x017094)` | `[0x1fb934,0x1fbb20)` | 5 |
| 4 | `0x0c1b45d0` / `0x0c1b474c` | `0x00557618` | `[0x017094,0x017280)` | `[0x1fbb20,0x1fbd0c)` | 5 |
| 6 | `0x0c1b45f6` / `0x0c1b46de` | `0x00557640` | `[0x017280,0x01746c)` | `[0x1fbd0c,0x1fbef8)` | 5 |

Each independently selected start is 492 bytes after the preceding start in its own image region. The recurring extent is 12 header bytes plus twenty 24-byte slots, but the constructors read the section count rather than processing all twenty. The Sensor extent after the fourth start ends at the next already identified Sensor record. The Main fourth extent is matched to that complete Sensor row; no bytes after `0x01746c` are claimed here. The copied patterns account for **1,968 matching bytes per side**, not 1,968 newly typed bytes.

In each active prefix, the two initial header words are zero and the third gives the section count. The low byte of each active tag word is 1. Both initializers load the same five binary32 values and reorder them for the recurrence rather than synthesizing new coefficients from a sampling-rate label. The remaining 1,464 bytes across the four repeated extents per side are all zero in this image. This is a storage observation only: the inactive slots are neither claimed as consumer reads nor added to the byte index.

## Exact coefficients, ideal comparison

For an ideal single lane, take each stored active row as `[tag,a1,a2,b0,b1,b2]`. With `z = exp(-2*pi*j*f)`, where f is cycles per sample, the cascade multiplies each section's `(b0+b1*z+b2*z^2)/(1+a1*z+a2*z^2)`. This uses the signs as **stored**; the runtime feedback additions instead use explicitly negated coefficients. At f=1/4 the equality holds independently for all four pairs:

| Factor | Ideal active-cascade magnitude at 1/4, dB, either copy |
| ---: | ---: |
| 2 | −28.752200 |
| 3 | −70.049305 |
| 4 | −74.259293 |
| 6 | −105.424663 |

The table is a calculation from stored coefficients before runtime feedback rounding, zero-order hold, decimation or other processing. It is not a measured frequency response or a claim that the two processors' complete paths agree.

<a id="checked-file-spans"></a>

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x19c684,0x19c69c)` | First Main factory: four coefficient addresses and two Thumb processor addresses. |
| `[0x19c80c,0x19c824)` | Second Main factory: the same six addresses in the same stored order. |

Each processor pointer is directly loaded and stored together with its filter state. The preceding terminal calls at `0x0c1b467e` and `0x0c1b4806` do not fall through into the pools. The remaining nearby bytes are not typed here. The [checker](../analysis/verify_ram2_mirrored_iir_resampler_presets.py) verifies the pinned stock image, both constructor paths, 48 new pointer bytes and all mirrored extents. No new roots or firmware execution.

```sh
python3 -B analysis/verify_ram2_mirrored_iir_resampler_presets.py unpacked.bin
```
