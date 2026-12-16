# CP0: exponentiated values and optional complex phase restoration

English | [Русский](cp0-complex-phase-restoration.ru.md) · [Local exponential helper](ram2-pcm-log-exp.md) · [Separate complex output mix](cp0-complex-audio-gain.md)

Stock **1.1.0.90** CP slot 0 includes an output stage that exponentiates a local real vector. It can write those values alone, or also use them to scale complex pairs after an optional magnitude division. The traced voice callback requests the **scalar output only**; the complex pair writes below are compiled alternatives, not a confirmed route in that callback or a device observation.

See also: [CP0 logarithmic magnitudes and source order](cp0-voice-log-magnitude.md).

## What the traced caller requests

At `0x002072a8`, the local `ns_3mic_vpu` path calls `0x002058b4`. It loads the scalar-output pointer from its module at +`0x128` and passes it at stack +`0x0c`. It explicitly passes zero at stack +8 for the complex-output pointer (`0x0020728c..0x00207294`). The callee's register and floating-point saves plus local stack allocation consume `0x58` bytes (`0x002058b4..0x002058bc`), so these two arguments appear as stack +`0x64` and +`0x60` inside the callee. The branch at `0x00205aae..0x00205ac2` distinguishes those destinations.

With a scalar destination, `0x00205ace` writes raw zero in element 0. The ordinary loops then store a scalar exponential for each output bin 1–256. The scalar-only route still reads the complex sources and computes their magnitudes, but uses the branches at `0x00205b34` and `0x00205bc6` to skip the corresponding pair stores. With a complex destination, `0x00205aba..0x00205abc` writes a complex zero in bin 0. An absent scalar destination selects the separate pair-only loops rather than altering the pair formula.

## Two logical source ranges and the strict magnitude gate

The stage reads its prepared scalar input through context +`0x18` at `0x00205a82` and passes each scalar to the established exponential entry `0x002081cc`. The output locations use the following split. The source labels refer to the entry registers of `0x002058b4`, not microphone channels or codec labels.

| Output bins | Scalar input indices | Complex source | Evidence |
| --- | --- | --- | --- |
| 1–95 | 0–94 | Original r3 | `0x00205ad4..0x00205b5c`; pair-only `0x00205c9e..0x00205d1c` |
| 96–256 | 95–255 | Original r2 | `0x00205b66..0x00205bee`; pair-only `0x00205d1e..0x00205d8c` |

The first complex counter advances by 8 through `0x2f8` bytes, with writes at offsets +8/+12. The second advances by 8 through `0x508` bytes, with writes at offsets +`0x300`/+`0x304`. Thus the counts are **95+161**, not 96+160. The second scalar input starts `0x17c` bytes into its array, and the second scalar output starts `0x180` bytes into its destination.

For a complex source pair `(re, im)` at the selected bin, the stage computes the fused magnitude-square and takes its square root before the comparison. With ordinary finite values it writes a normalized-and-scaled pair only for magnitude **strictly greater** than the binary32 epsilon `0x2edbe6ff` (about 1e−10). At or below that threshold the original components are multiplied by the same exponential, without division and without replacing them with zero.

```text
g = local_exp(scalar[i])
mag = sqrt32(fma32(re, re, b32(im * im)))
if mag > epsilon:
    re, im = b32(re / mag), b32(im / mag)
out_pair[k] = (b32(re * g), b32(im * g))   # only if complex output is requested
out_scalar[k] = g                        # only if scalar output is requested
```

Here `b32` rounds to binary32, `sqrt32` is the rounded square root, and `fma32` rounds the combined product and addition once. Both components use separate divisions before multiplication; the code does not form a common reciprocal. For example, with synthetic **g=2**, the pairs **(3,4)** and **(0,5)** at bins 95 and 96 give words **(`0x3f99999a`, `0x3fcccccd`)** and **(`0x00000000`, `0x40000000`)**. A pair **(epsilon,0)** at the exact magnitude threshold instead gives **(`0x2f5be6ff`, `0x00000000`)**, because it is not normalized. These are host computations using a supplied gain, not firmware output.

## Checked file spans

The spans below add **8 typed bytes**. They encode the same binary32 word but have separate PC-relative reads. No new code roots are needed.

| Half-open unpacked range | Confirmed use |
| --- | --- |
| `[0x022d50,0x022d54)` | Epsilon read at `0x00205ada` and `0x00205b62` on the scalar-destination branch. |
| `[0x022ed0,0x022ed4)` | Independent epsilon literal at `0x00205c9e` and `0x00205d1e` on the pair-only branch. |

The [read-only checker](../analysis/verify_cp0_complex_phase_restoration.py) pins the stock image and witnesses the caller, two buffer ranges, magnitude tests and nominal examples without loading a model or executing firmware.

```sh
python3 analysis/verify_cp0_complex_phase_restoration.py unpacked.bin
```
