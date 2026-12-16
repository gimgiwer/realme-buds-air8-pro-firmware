# CP8: a fixed-point DCT-IV in the synthesis path

English | [Русский](cp8-real-synthesis-dct.ru.md) · [Input and output rotations](cp8-synthesis-rotations.md) · [Complex transform checks](cp8-joined-transforms.md)

For stock 1.1.0.90 CP8, the pre-rotation, complex transform and post-rotation together implement the structure of an **unnormalized type-IV discrete cosine transform**. The intermediate has P real words for P = 240, 480 or 960. The fixed-point result is not identical to an exact DCT-IV. This comparison stops before expansion, windowing and overlap, and does not establish a codec mode or a lossless path.

See also: [LHDC v5 two-block inverse transform and overlap](cp8-imdct-overlap.md).

## Generating two different rotation tables

Write R = P/2 for the complex transform length. For each k from 0 to R−1 the constructor at `0x00207040` produces one pre-rotation pair at state +`0x18` and one post-rotation pair at +`0x1c`. Both store cosine followed by sine. The first uses k+¼, the second k. The word at file `0x04009c` is binary32 −π rounded to `0xc0490fdb`; `0x0400a0` holds 2³¹, word `0x4f000000`.

| Step | Pre-rotation | Post-rotation |
| --- | --- | --- |
| Angle in binary32 | `0x00207118..0x00207120` | `0x0020719c..0x002071a0` |
| Binary64 cosine and sine calls | `0x00207134`, `0x0020715c` | `0x002071b4`, `0x002071dc` |
| Scale the narrowed results | `0x00207144`, `0x0020716c` | `0x002071c4`, `0x002071ec` |
| Store after signed bounds checks | `0x00207178..0x00207198`, `0x0020734a..0x00207378` | `0x002070e6..0x0020710a`, `0x002071f8..0x00207248` |

```text
angle(k, offset) = b32(b32(b32(k + offset) * b32(-pi)) / P)
word(z) = clamp_i32(trunc_i64(b32(b32(z) * 2^31)))
pair(k, offset) = (word(cos64(angle)), word(sin64(angle)))
pre[k] = pair(k, 0.25)
post[k] = pair(k, 0)
```

The angle widens at `0x002bba1c`; the two trigonometric results narrow at `0x002bc090`. The conversion at `0x002bc41c` handles a negative value by converting its magnitude and negating the resulting integer. At these magnitudes the upper 32-bit part computed at `0x002bc474` is zero. The low part truncates toward zero. At k = 0 the post-rotation cosine reaches +2³¹ and therefore clamps to 2147483647. This is different from the [complex twiddle generator](cp8-generated-twiddles.md), which uses 2³¹−1, adds ½ and takes the floor.

The checker compares 1,680 reconstructed pairs against host trigonometry at the same binary32 angles and verifies the six ordered sequences. The first pre-rotation pairs for R = 120, 240 and 480 are respectively (2147472128, −7027611), (2147480832, −3513810) and (2147482880, −1756905). All three post-rotation tables start at (2147483647, 0).

## Why a type-IV cosine transform appears

For the mathematical comparison, ignore rounding and use ideal angles. Let i index input pairs and k index output pairs. Input pair i is x[2i] + 𝑖·x[P−1−2i], where 𝑖 is the imaginary unit. The pre-rotation, negative-sign Fourier kernel and post-rotation contribute a total phase of −θ. The multiplication by R after the transform cancels the 1/R stage normalization in this ideal calculation.

```text
theta = pi/P * (i + 1/4 + 4*i*k + k)
      = pi/P * (2*i + 1/2) * (2*k + 1/2)
U[2*k]       = sum_i (x[2*i] * cos(theta) + x[P-1-2*i] * sin(theta))
U[P-1-2*k]   = sum_i (x[2*i] * sin(theta) - x[P-1-2*i] * cos(theta))
DCT_IV(x)[m] = sum_n x[n] * cos(pi/P * (n + 1/2) * (m + 1/2))
```

The reflected input and output indices turn cosines into sines by the half-turn identities above. The reversed output is the negative imaginary part, not the imaginary part. This gives natural order for all P real DCT-IV outputs. The actual code shifts signed products, rounds internal butterflies and wraps the post-transform multiplication, so the mathematical identity does not remove those operations.

## Host comparison

For each P, the first input has a single value 2²² at index 17. The second uses signed values from a deterministic integer sequence. The independent cosine sum uses no FFT code and compares all P real positions. The control replaces only the pre-rotation table with the zero-offset table, removing the quarter-step from the host calculation.

| P | Maximum error, impulse | Maximum error, mixed | Maximum error, mixed without quarter-step |
| ---: | ---: | ---: | ---: |
| 240 | 169.29739 | 480.14419 | 55275.60977 |
| 480 | 345.83252 | 1061.07672 | 40298.12086 |
| 960 | 727.38301 | 3017.01114 | 33396.44953 |

The errors are in unnormalized intermediate integer units, not PCM levels. They are larger than the [normalized FFT differences](cp8-joined-transforms.md) because the calculation now includes both rotations and the multiplication by R. They describe only the given inputs.

## Checked file spans

The two high halves at file `[0x00df34,0x00df3c)` are `0x3df00000` and `0x41f00000`. Loads at `0x002bc47c` and `0x002bc492` combine them with low words of zero to form binary64 scales 2⁻³² and 2³² for splitting the magnitude. The constructor's calls at `0x00207128`, `0x0020713c` and `0x0020714c` identify the three conversion entries in the RAM2 view. Only the eight literal bytes are new data; the rotation constants and arrays are not counted again.

Run `python3 -B analysis/verify_cp8_real_synthesis_dct.py unpacked.bin`. The [checker](../analysis/verify_cp8_real_synthesis_dct.py) uses the pinned image and host arithmetic only. It does not execute or modify the firmware.
