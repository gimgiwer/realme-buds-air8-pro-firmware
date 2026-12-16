# CP slot 6: the 120-pair transform's rotation wrapper

English | [Русский](cp6-r120-rotation-wrapper.ru.md) · [Joined 120-pair transform](cp6-r120-joined-transform.md) · [Rotation table setup](cp6-numeric-tables.md) · [Separate overlap stage](cp6-post-transform-math.md)

Stock **1.1.0.90** CP6 wraps its 120-complex-pair transform in two binary32 rotations on the **240-word** synthesis path. It reads forward even words and backward odd words, rotates them into complex work pairs, then scales and writes the transformed results back in that same even/odd pattern. This report describes the path through the rotation wrapper, not the subsequent window multiplication or history addition.

## Buffer and coefficient routes

The ordinary worker calls `0x002064d0` at `0x00200c00` and passes distinct channel regions +`0x2f0` and +`0x7f0` for the real working sequence and the separate complex scratch. The call at `0x002064e6` passes them as r1 and r2 to the wrapper at `0x002039a8`. The two rotation-array pointers are taken from the calculation object at +4 and +8 (`0x002039b8`). A third work pointer, loaded at `0x002039d4/0x002039d6`, is the final scatter destination of the [120-pair transform](cp6-r120-joined-transform.md). The post-loop reads from this destination and writes back into the real working sequence; incoming words have already been read by then.

For the length-240 branch at `0x00203a88/0x00203a8a`, the arithmetic shift of the positive object length gives 120. The wrapper computes **S = 1/sqrt(120)** as two binary32 operations: first square root, then division at `0x002039dc/0x002039e6`. The corresponding host binary32 words are **`0x412f456f`** for the root and **`0x3dbaf4ba`** for S. The scale is applied after the second rotation. It is not part of the unnormalized mixed-radix core.

## Exact pairing, partial products and stores

The pre-loop at `0x002039fc..0x00203a82` pulls two even samples forward and two odd samples backward per iteration. Its first terms use separate negated multiplication and multiplication, then the two FMA operations at `0x00203a10/0x00203a2c`. Both nominal complex components therefore round an initial product before adding the other product with one final rounding. The second sample pair in each iteration has the same order. The post-loop at `0x00203a9e..0x00203b12` uses that same arithmetic on the naturally ordered output. It does a separate multiply by S, with negation on the imaginary component before writing the odd side.

```text
rotate((x,y), (a,b)):
    re = fma32(x, a, -b32(y*b))
    im = fma32(y, a,  b32(x*b))
    return (re, im)

S = b32(1 / sqrt32(120))
for i = 0..119:
    work[i] = rotate((input[2*i], input[239-2*i]), pre[i])
natural = CP6_R120_transform(work)
for i = 0..119:
    z = rotate(natural[i], post[i])
    output[2*i]     =  b32(z.re * S)
    output[239-2*i] = -b32(z.im * S)
```

Here `b32` and `sqrt32` round their result once to binary32, and `fma32` is fused. For instance, the post-loop's first two real stores are at `0x00203aca/0x00203b0a`, and its first two imaginary stores at `0x00203ace/0x00203b0e`. Since each iteration advances the forward cursor by 16 bytes and retreats the reverse end by 16, the two runs visit **exactly 120 even and 120 odd positions**, all distinct. An adjacent synthesis overlap worker reads the resulting real sequence later; its coefficients and history are not inputs to these rotation formulas.

## Host-only checks

With both supplied rotation arrays set to (1,0) everywhere and only the last input word set to 1, the joined arithmetic writes zero to every even position and **−S** to every odd position. A separate local rounding test takes x = binary32 `0x3f800001`, y = 1 and a = b = binary32 `0x3f3504f3`. The real component is **`0x33b504f3`**, not **`0x33800000`** as it would be if both products were rounded before subtracting.

For a mixed sequence with supplied pre/post angles rounded to binary32 on the host, a double-precision reference uses ordinary complex multiplication and a direct DFT, not the staged butterfly or the fused operation order. The checked wrapper output differs by at most **0.00000307** per real working word on this example. The example uses explicit host rotation coefficients, not claimed bit patterns from the firmware's trig generator, and is not an output-quality measurement.

The [checker](../analysis/verify_cp6_r120_rotation_wrapper.py) verifies the pinned image and exact wrapper operations. It checks the parity walks, scale words and end-to-end host arithmetic without executing firmware. No byte annotations or code roots are added.

```sh
python3 -B analysis/verify_cp6_r120_rotation_wrapper.py unpacked.bin
```
