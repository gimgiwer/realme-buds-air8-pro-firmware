# CP0 sigmoid and tanh with signed 16-bit output

English | [Русский](cp0-quantized-activation.ru.md) · [Stored tables and float wrappers](init-audio-state.md#sigmoid-and-tanh-lookups) · [CP0 GRU](cp0-gru-operator.md)

The stock **1.1.0.90** slot-0 image contains two wrappers that compute table-interpolated sigmoid and tanh and write signed 16-bit values. The separately traced GRU uses the **float-output** wrappers, not these signed-output entries. This page describes compiled arithmetic, not a confirmed call on the earbuds or a Bluetooth PCM format.

See also: [CP0 PReLU groups and signed quantization](cp0-prelu-quantization.md).

## Wrapper arguments and one shared worker

Both signed-output wrappers take a binary32 input vector, a signed 16-bit output vector, an element count and a scale argument `Q`. At each entry, the fourth integer register computes `1 << (15 − Q)`, which is converted from signed 32-bit to binary32 before that register is replaced by the table pointer. For ordinary `0 ≤ Q ≤ 15`, the result is the gain `2^(15 − Q)`. This is a local scale, not a bit depth negotiation.

| Variant | Float entry → float worker | Signed-output entry → shared worker | Clamp and grid | Initialized table address |
| --- | --- | --- | --- | --- |
| Sigmoid | `0x00202a60` → `0x00200b84` | `0x00202a7c`; tail branch at `0x00202aa2` → `0x00200cec` | −10 to +10, 16 steps per unit | `0x200cce74` |
| Tanh | `0x00202aac` → `0x00200b84` | `0x00202acc`; tail branch at `0x00202af2` → `0x00200cec` | −6 to +6, 32 steps per unit | `0x200cd37c` |

For finite samples, the shared worker's pair loop starts at `0x00200d28` and advances the read and write cursors by 8 and 4 bytes, respectively. It processes `N & ~1` values this way. When an element remains, `0x00200e3e` loads input index `N & ~1`, and `0x00200ec0` stores the corresponding halfword. This is a scalar tail, not an extra padded pair.

## Interpolation and signed conversion

Each path clamps before adding the interval bias and multiplying by the grid density. The floor helper at `0x002081f8` returns the integral float through `VRINTM.F32`. The table reads at `0x00200d9c..0x00200dc8` and `0x00200e86..0x00200e8a` use the selected entry and its immediate successor. Subtracting the neighbors is separate from the fused multiply-add. The scale multiply happens after interpolation, then a positive scaled value gets +0.5 and a nonpositive value gets −0.5. The code truncates toward zero and applies `SSAT #16` before storing the halfword. The pair conversion at `0x00200dd4..0x00200e24` and scalar conversion at `0x00200e92..0x00200ec0` use the same arithmetic.

```text
z = b32(clamp(x, lo, hi) + hi)     # both wrapper intervals are symmetric
t = b32(z * grid)
i = floor(t)
r = b32(t - i)
delta = b32(T[i+1] - T[i])
y = fma32(delta, r, T[i])
a = b32(y * gain)
biased = b32(a + (0.5 if a > 0 else -0.5))
output = sat16(trunc_toward_zero(biased))
```

Here `b32` denotes a binary32-rounded operation and `fma32` rounds the combined product and addition once. Exact signed half-integer values such as ±1.5 become ±2. The bias is itself added in binary32; it is not an abstract round instruction.

Using the stored words with synthetic inputs, five sigmoid values **[−10, −0.09375, 0, 0.09375, 10]** with **Q=7** become **[0, 122, 128, 134, 256]**. Five tanh values **[−6, −0.046875, 0, 0.046875, 6]** with **Q=0** become **[−32768, −1535, 0, 1535, 32767]**. At the positive tanh endpoint, the neighbor is a stored zero word but the remainder is zero. The result uses the nonzero endpoint value; the intermediate integer is 32768 and saturation changes it to 32767. These are host computations, not recorded output.

## Checked file spans

The checked literal pools below total **24 bytes**. Ranges are half-open in the unpacked file. The backing tables were mapped separately and are not counted again.

| Unpacked range | Consumer | Stored value(s) |
| --- | --- | --- |
| `[0x01fba0,0x01fba4)` | Float sigmoid load at `0x00202a64` | Table pointer `0x200cce74` |
| `[0x01fbd0,0x01fbd4)` | Signed-output sigmoid load at `0x00202a94` | Table pointer `0x200cce74` |
| `[0x01fbec,0x01fbf4)` | Float tanh loads at `0x00202ab0` and `0x00202ab4` | Grid binary32 word `0x42000000`, table pointer `0x200cd37c` |
| `[0x01fc20,0x01fc28)` | Signed-output tanh loads at `0x00202ae4` and `0x00202ae8` | Grid binary32 word `0x42000000`, table pointer `0x200cd37c` |

Adding the two witnessed wrapper entries to the static walk adds **564 candidate instruction bytes**: `[0x01de14,0x01dff4)` for the shared worker, `[0x01fba4,0x01fbce)` for the sigmoid wrapper, and `[0x01fbf4,0x01fc1e)` for the tanh wrapper. These code intervals do not include the adjacent literal pools or alignment halfwords. Neither the checked code nor these candidates establish runtime reachability from the traced GRU.

The [read-only checker](../analysis/verify_cp0_quantized_activation.py) checks the pinned digest, direct branches, loads, pair/tail paths and the host-side numerical examples.

```sh
python3 analysis/verify_cp0_quantized_activation.py unpacked.bin
```
