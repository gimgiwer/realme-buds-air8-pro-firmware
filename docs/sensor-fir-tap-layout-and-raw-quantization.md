# Sensor FIR: clamped tap layouts and separate raw quantization

English | [Русский](sensor-fir-tap-layout-and-raw-quantization.ru.md) · [FIR history and cadence](sensor-fir.md#when-the-adaptive-path-updates) · [Secondary spectrum](sensor-spectral-state-update.md) · [Separate generated 320-word bank](sensor-fir-generated-bank-q15.md)

In stock **1.1.0.90**, one Sensor FIR update reads 160 time-domain taps from a private inverse result. It clips them for three working layouts, but the separate signed-32 conversion still uses the **raw** taps. The finite gate looks only at the first raw tap. This reconstruction stops at writes to the local buffers, not a coefficient-bank activation.

See also: [Sensor FIR: power-ratio calculation](sensor-fir-power-ratio-report.md).

## Full inverse scratch, two clears and one scalar gate

The ordinary parent constructor at `0x004c3bc4..0x004c3bca` requests `0x1e00` bytes for the scratch array pointed to by `F+0x5c`. When the modulo-four check at `0x004c58c2..0x004c58c8` passes, both that array and the separate spaced array at `0x20320308` are cleared via `0x004c58ee/0x004c5900 → 0x005411dc`. Each call passes `0x780` **float words**, not bytes: 1,920 words or 7,680 bytes per array.

The readout at `0x004c5908 → 0x004c839c` takes the [single 320-word secondary partition](sensor4-modes.md#secondary-anc-frame-geometry). For each partition it multiplies the coefficient spectrum pointed to by `S+0x44` by one binary32 reciprocal of N (`0x004c83c2..0x004c83d6`), takes the inverse using the plan at `S+0xa0` (`0x004c83e2 → 0x004c9d34`), then copies N time-domain words from `S+0xa4` to the raw scratch (`0x004c83e6..0x004c83f0`). This is a scale **before** the inverse, not an assertion of an extra post-transform division.

The first word is tested against binary32 `0x3f666666` and `0xbf666666` at `0x004c590c..0x004c5932`. For finite inputs the accepted interval includes both stored ±0.9 boundaries. The other taps do not participate in this gate. The accepted path takes the first 160 time-domain values; values after that prefix do not enter these three layouts or the signed-32 conversion.

## The same tap, three clamped destinations and one raw source

For each accepted tap the loop at `0x004c5976..0x004c5a8a` computes the clamp to [−1,+1]. Each group of five advances the raw and forward index by five, the reverse index by minus five, and the spaced destination by 60 words. For raw scratch value `T[j]`, with j from 0 to 159, the three stores are:

| Destination | Word index | Value |
|---|---:|---|
| Forward array at `0x20322108` | j | Clamped tap |
| Array pointed to by `F+0x128` | 159−j | Clamped tap |
| Spaced array at `0x20320308` | 12j | Clamped tap |

In the spaced array the last store is at index 1908; every other slot retains the zero from the earlier clear. The forward clamped words are the input to the local history shift at `0x004c5baa`. A separate reset clears the three 160-word history blocks by passing 480 words at `0x004c6660..0x004c6668`.

The quantizer at `0x004c5bae..0x004c5d08` instead reloads the original pointer `F+0x5c`. Each raw source word is multiplied by binary32 **8,388,352** (`0x4afffe00`) and converted with `VCVT.S32.F32` before storing a signed 32-bit word. There is no [−1,+1] clamp in this local writer. For finite representable products the conversion truncates toward zero.

```text
if lower <= T[0] <= upper:
    for j in 0..159:
        c = min(1, max(-1, T[j]))
        forward[j] = c
        reverse[159-j] = c
        spaced[12*j] = c
    for j in 0..159:
        signed[j] = truncate_i32(R32(T[j] * 8388352))
```

For an artificial accepted prefix with `T[0]=0.5`, `T[1]=1.25`, `T[2]=−1.25` and `T[159]=0.25`, the contiguous clamped values are 0.5, 1, −1 and 0.25 at those positions. Their corresponding signed results are **4,194,176; 10,485,440; −10,485,440; and 2,097,088**. Converting the clamped second tap would instead give 8,388,352. This distinguishes the sources; it neither exercises the device nor makes claims about the consumer of the signed words.

## Checked file spans

The positive-zero literal at `[0x1ed298,0x1ed29c)` is loaded at `0x004c58d8` for both pre-readout clears. The distinct positive-zero literal at `[0x1ede8c,0x1ede90)` is loaded at `0x004c665c` for the history clear. They add **8 documented bytes** and no code roots. The [offline checker](../analysis/verify_sensor_fir_tap_layout_and_raw_quantization.py) pins the clears, layout joins and finite gate/conversion examples without running firmware.
