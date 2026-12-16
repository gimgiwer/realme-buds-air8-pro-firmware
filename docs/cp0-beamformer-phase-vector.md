# CP0 beamformer: 160 phase pairs and their initial state

English | [Русский](cp0-beamformer-phase-vector.ru.md) · [Cross-statistic worker](cp0-voice-filter-literals.md) · [Separate ANF instance](cp0-spectral-normalization.md)

Stock **1.1.0.90** slot 0 initializes a vector of complex phase pairs for the companion beamformer worker. It builds this vector numerically and initializes a separate four-word state per bin. Neither operation identifies a physical microphone, measures a direction or proves that a particular configuration ran on hardware.

See also: [CP0 beamformer complex weights and output](cp0-beamformer-complex-output.md).

## Two different constructor calls

The local `bf_3mic_vpu` constructor calls `0x00204a3c` with **104** at `0x002056a0..0x002056a4` and stores that ANF object at +`0x10`. Separately, `0x002056ac..0x002056b4` calls `0x002053d0` with **160** and stores this object at +`0x14`. The latter pointer goes to the checked cross-statistic call `0x002057c8` → `0x00205444`. The two counts therefore describe different instances, not inconsistent dimensions of one array.

The 160-bin constructor requests **2,560 bytes** for four-word state rows, **1,280 bytes** for complex pairs and 24 bytes for its local configuration. In that configuration it writes signed angle word 0 at +`0x0c` and loads the binary32 scale at +8 from the literal `0x3c99999a` (about 0.01875). These are direct local initialization values, not distances or positions measured from the hardware. The constructor passes the configuration to `0x002052e4` at `0x0020542e`; that routine copies the 24 bytes and builds the phase vector.

## Exact binary32 phase order

The builder reads the angle word with signed integer-to-binary32 conversion, then multiplies by the stored π and divides by 180. It takes the cosine, separately multiplies by the configuration scale and divides by the literal 343. For each k from 0 to 159 on the checked constructor path, it scales the bin index by **8000**, **1/256**, the stored **2π**, and that local factor, in that order. The constants are operands of this formula, not a reported output rate or proof of a physical unit.

```text
radians = b32(b32(b32(angle_s32) * pi32) / 180)
factor  = b32(b32(scale_f32 * local_cos(radians)) / 343)
for k in 0..N-1:
    f = b32(b32(k) * 8000)
    f = b32(f * (1/256))
    t = b32(b32(f * tau32) * factor)
    phase[k] = (local_cos(t), -local_sin(t))
```

Here `b32` rounds a result to binary32. The **separate** multiply operations at `0x0020534a..0x00205358` do not imply a single precombined constant. Cosine goes through `0x002081f4` → `0x0020e160` → `0x0c1b2f28`; sine goes through `0x002081f0` → `0x0020e1a0` → `0x0c1b2fb0`. These targets also match the previously traced [XIP filter-math calls](ram2-final-audio.md) at `0x0c0e188a` and `0x0c0e1808`. The phase stores at `0x00205376..0x0020537e` write cosine first and explicitly negate sine for the second word.

Using the stored angle and scale in a finite host computation, `cos(0)=1` gives factor word `0x386547cd`. The phase arguments at bins **0, 1, 32, 159** then have words **`0x00000000`, `0x3c2fdb1e`, `0x3eafdb1e`, `0x3fda722f`**. These examples verify the ordered phase inputs, not bit-exact results of the firmware's trig kernels.

## Separate state words

After writing the complex vector through object +8, the initializer walks the separate state pointer at object +4 in 16-byte steps. At `0x0020538a..0x0020539e` it writes a repeated **`0x3a83126f`** (about 0.001) to the first two words and raw zero to the third and fourth. These are the diagonal and cross-term fields used by the separately described worker; they are not entries of the cosine/sine vector.

## Checked file spans

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x0224d8,0x0224f4)` | π, 180, 343, 8000, 1/256, 2π and the separate state seed. |
| `[0x022568,0x02256c)` | Constructor's default scale word. |
| `[0x02b294,0x02b298)` | CP0 cosine veneer target with Thumb bit set. |
| `[0x02b2d4,0x02b2d8)` | CP0 sine veneer target with Thumb bit set. |

These four spans add **40 typed bytes**. The function bodies were already covered by the static walk; there are no new roots. The [read-only checker](../analysis/verify_cp0_beamformer_phase_vector.py) pins the stock image and witnesses the separate constructors, literal reads, ordered arithmetic and host phase examples.

```sh
python3 analysis/verify_cp0_beamformer_phase_vector.py unpacked.bin
```
