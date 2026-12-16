# Main RAM2 and Sensor half-windows: seven identical arrays

English | [Русский](ram2-mirrored-half-window-bank.ru.md) · [Main selector](ram2-utilities.md#half-window-descriptor-selector) · [Previously traced Main arrays](ram2-tail.md#six-consumed-half-window-arrays) · [Sensor arrays](sensor5-data.md) · [Sensor window energy](sensor-window-overlap-energy.md)

Stock **1.1.0.90** contains byte-identical copies of seven signed 16-bit half-window arrays in Main RAM2 and Sensor data. The matching extents total **2,062 bytes on each side**. This identifies the previously untyped Main 256/160 array, **258 bytes**, without establishing a Main runtime read of that row.

See also: [Main and sensor: four matching IIR presets](ram2-mirrored-iir-resampler-presets.md).

## Independent selector and storage evidence

For transform size 256, the Main selector `0x002c2d50` takes the frame-size-160 branch at `0x002c2d86..0x002c2d90`, writes a zero flag and reads the pointer from file `0x0148a8`. The value `0x200c4b2c` maps to file `0x0165b4`, the start of the row shown below. The Sensor selector `0x004d1d2c` separately compares frame 160 at `0x004d1d92`; its return block `0x004d1d98..0x004d1da4` builds `0x202e1146` and also writes flag zero. That address maps to file `0x1fb372`. The Sensor table has an independently bounded 129-word extent. Every corresponding Main halfword matches it, including both endpoints. The adjacent zero halfwords are outside the new annotation.

| Transform / frame | Main unpacked file range | Sensor unpacked file range | Signed halfwords in each copy |
| --- | --- | --- | ---: |
| 128 / 60 | `[0x016bc4,0x016c46)` | `[0x1fb1ee,0x1fb270)` | 65 |
| 128 / 64 | `[0x016530,0x0165b2)` | `[0x1fae68,0x1faeea)` | 65 |
| 256 / 120 | `[0x01642c,0x01652e)` | `[0x1fb270,0x1fb372)` | 129 |
| 256 / 128 | `[0x0168bc,0x0169be)` | `[0x1faeea,0x1fafec)` | 129 |
| **256 / 160** | `[0x0165b4,0x0166b6)` | `[0x1fb372,0x1fb474)` | **129** |
| 512 / 240 | `[0x0166b8,0x0168ba)` | `[0x1fb474,0x1fb676)` | 257 |
| 512 / 256 | `[0x0169c0,0x016bc2)` | `[0x1fafec,0x1fb1ee)` | 257 |

Only the bold Main row is newly typed. The other six Main extents were already supported by bounded coefficient reads, and the Sensor extents were already documented. The two examined Main initializers still do not supply frame 160. Exact storage identity with the independently bounded Sensor row and the Main selector pointer identify the Main array; they do not prove that either constructor consumes it.

## Exact stored shape and offline check

For the 256/160 row, all 129 stored words agree with the following expression. Round to the nearest integer, taking the positive half-tie upward. This fits the shipped values, not necessarily the original source generator.

```text
q[k] = nearest_integer(32767 * sin(pi * min(k, 96) / 192)),  0 <= k <= 128
```

The first values are [0, 536, 1072, 1608]. The plateau of 32,767 begins at index 96. At index 32, using the exact sine value 1/2 gives 16,383.5 and the stored word 16,384. A binary64 sine evaluated slightly below 1/2 can give the wrong integer on that tie.

For an offline check only, mirror the half-window without duplicating positions 0 and 128, to make 256 weights. Divide each signed word by 32,768 and sum the squares for each of the 160 hop phases. The smallest and largest exact squared sums are **1,073,637,058 / 2³⁰** and **1,073,708,521 / 2³⁰**, respectively. Example phases attaining them are 17 and 44. This characterizes the stored window under this calculation, not an observed overlap-add or the time response of a device.

## Checked file span

The [checker](../analysis/verify_ram2_mirrored_half_window_bank.py) verifies the pinned stock image, the two positive selector branches, all seven paired extents and the 129-word shape and energy check. Only `[0x0165b4,0x0166b6)` adds data to the map. No new roots or firmware execution.

```sh
python3 -B analysis/verify_ram2_mirrored_half_window_bank.py unpacked.bin
```
