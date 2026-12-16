# CP0 beamformer: directly read stock parameters

English | [Русский](cp0-beamformer-stock-parameters.ru.md) · [Stock voice preset directory](ram1-voice-dsp.md) · [Scalar threshold map](cp0-voice-setup-scalar-maps.md) · [Phase vector](cp0-beamformer-phase-vector.md) · [Spectral state update](cp0-spectral-normalization.md)

The stock **1.1.0.90** beamformer parameter record has a known 100-byte boundary. Five words have a verified local use: the processing gate, one input to two scalar maps, retention for one spectral update and the phase-vector scale and angle. This promotes **20 bytes**, not the whole record, and does not establish that the preset was active on a device.

## Where the five words enter

The existing preset row at `0x00a388` supplies RAM pointer `0x200b81dc`, size 100 and module ID `0x031100`. The corresponding module points to the ordinary setter `0x002056f0`. On the normal stock-record path the setter passes the subrecords at +4, +`0x20` and +`0x4c` to three local setup helpers. The saved whole record is also used by the process callback. The following offsets are relative to the stock parameter record, not to the state of those helpers.

| Main RAM1 file range | Stock word(s) | Direct use |
| --- | --- | --- |
| `[0x00a08c,0x00a090)` | u32 **1** | The process callback loads the saved record's first word at `0x0020575e`. Nonzero selects the ordinary processing branch at `0x00205766`; the zero branch copies existing lane buffers. |
| `[0x00a09c,0x00a0a0)` | `0xc2200000`, f32 **−40** | At record +`0x10`; the first setup helper reads its own subrecord +`0x0c` at `0x0020443a` and reads the saved copy again at `0x00204460`. |
| `[0x00a0b0,0x00a0b4)` | `0x3f733333`, f32 **about 0.95** | At record +`0x24`; the second subrecord is copied locally. Its +4 value is loaded at `0x00204b5a` and passed at `0x00204d7a..0x00204d84` as retention α. |
| `[0x00a0e0,0x00a0e8)` | `0x3c9930be`, f32 **about 0.0187**; i32 **0** | The phase builder reads its subrecord +8 and +`0x0c` at `0x0020530a` and `0x002052fe`, respectively. The second value is converted from signed integer. |

The retention observation is specific to the branch that passes α to `0x00203024`, which uses separately rounded `1 − α` for the new observation and one fused operation for the old contribution. It does not label every smoothing coefficient or infer the scheduling of that branch.

## Finite host controls with the stored fields

The [earlier scalar map](cp0-voice-setup-scalar-maps.md) computes log(10), multiplies by the source value, then divides by 20 or 10 before calling the finite exp core. Feeding the now identified stock value −40 through that same rounded map gives **`0x3c23d70a`** for the first result and **`0x40d1b716`** for the second after scaling by 65,536. The latter is the threshold later compared with selected power. For the retention branch, binary32 `1 − α` is **`0x3d4cccd0`**; a synthetic old power 0.25 and observation 4 give **`0x3ee00002`** after the independent observation multiply and fused update.

The [phase constructor](cp0-beamformer-phase-vector.md) starts with angle zero and a different scale, **`0x3c99999a`**. The stock setter's angle is also zero but its scale is the slightly smaller value in the table. Using the established binary32 operation order and cos(0)=1, the **phase input** words differ as follows. No trig result or physical geometry is inferred from this comparison.

| Input source | Scale factor after division | Bin 1 angle word | Bin 32 angle word | Bin 159 angle word |
| --- | --- | --- | --- | --- |
| Constructor default | `0x386547cd` | `0x3c2fdb1e` | `0x3eafdb1e` | `0x3fda722f` |
| Stock setter record | `0x3864ab47` | `0x3c2f6311` | `0x3eaf6311` | `0x3fd9dd0f` |

The [checker](../analysis/verify_cp0_beamformer_stock_parameters.py) pins the stock image and verifies the bounded parameter and local DSP references. The other 80 beamformer bytes remain bounded opaque; the neighboring noise-suppression record is not interpreted here. No new roots or firmware execution.

<a id="checked-file-spans"></a>

## Checked file spans

The four promoted ranges appear in the field table above. No bytes outside the already established beamformer record are reclassified.

```sh
python3 -B analysis/verify_cp0_beamformer_stock_parameters.py unpacked.bin
```
