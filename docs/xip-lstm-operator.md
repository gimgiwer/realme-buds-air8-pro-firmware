# Main XIP: the LSTM voice operator

English | [Русский](xip-lstm-operator.ru.md) · [Register-all and activation functions](init-audio-state.md) · [Signed quantization](xip-add-operator.md)

The compiled `LSTM` callback in **1.1.0.90** updates one float state vector in place. It gates the previous state and a new candidate separately, adds the two products, then produces signed halfwords from the activated new state. This pass traces the ordinary compiled DSP path, without reading a model or proving that the callback ran on the earbuds.

## Constructor, buffers and status

Register-all entry 6 at file `0x242dc8` points to the existing descriptor at file `0x2073b8`, with ID `0x0005` and constructor word `0x0c10a695` at file `0x2073bc`. The constructor's code range is `[0x0c10a694, 0x0c10a702)`, followed by an alignment halfword. The PC-relative load at `0x0c10a698` reads `0x0c10a719` from file `0x0f2704`, and the store at `0x0c10a6a4` installs it at instance offset +`0x44`. This callback runs in `[0x0c10a718, 0x0c10a8cc)`.

The constructor loads a halfword at shape-record offset +`0x02`, then asks the allocator for two equal buffers of 16 bytes times that value, aligned to 16. The returned pointers enter instance offsets +`0x24` and +`0x28`. It checks the parameter-count halfword at instance +`0x14` for exactly 3 at `0x0c10a6d4..0x0c10a6da`, even though the diagnostic text describes a count that is too small. On that exact-count branch it returns the word at caller offset +`0x24`, with a diagnostic when nonzero. On other counts it returns `0x80000010`. Both logging calls at `0x0c10a6ea` and `0x0c10a6fa` have explicit continuation and return code.

The known four-descriptor stock CP registration does not contain this descriptor. Register-all metadata and the static call chain cannot establish live use.

## Four scratch blocks and recurrent state

The run callback treats the first 20-byte link as its input, the second as the writable float state vector and the last as the signed-halfword output. It computes each data address from the buffer record's base plus the sum of the link's two offset words, scaled by the high byte of its type halfword. This is address arithmetic; it does not identify a physical audio channel. The element count N for the vector gate arithmetic at `0x0c10a80e` is the product of shape halfwords +`0x02` and +`0x04`.

The two preparation calls at `0x0c10a7f6` and `0x0c10a81c` enter `0x00200ecc` through the same XIP veneer. The first call passes the current input and the second passes the existing output link data before it is overwritten. The caller supplies parameter pointers and separate reciprocal binary32 scales. The traced gate arithmetic starts from the four unactivated blocks already in the first scratch area A. The model coefficients and the internal calculation that produced those four blocks are outside this reconstruction.

| Call sites | Observed operation |
| --- | --- |
| `0x0c10a82a`, `0x0c10a84c`, `0x0c10a860` | Read unactivated blocks A0, A1 and A3. The sigmoid wrapper at `0x00202a60` writes B0, B1 and B3 in the second scratch area. |
| `0x0c10a83e` | The tanh wrapper at `0x00202aac` reads A2 and writes candidate B2. |
| `0x0c10a870`, `0x0c10a87c` | The multiply leaf at `0x0020269c` forms A1 = old state × B1 and A0 = B0 × B2. |
| `0x0c10a888` | The add leaf at `0x00202600` writes A1 + A0 back to the float state buffer. |
| `0x0c10a892`, `0x0c10a89e` | Apply tanh to the new state into A0, then multiply A0 by B3 in place. |
| `0x0c10a8bc` | Send A0 to signed quantization at `0x00201b44`, with output scale from the last link's fractional field. |

The pointer to block j is the scratch base plus j × N words. The state update uses two rounded binary32 products, then a separate rounded add. It does not fuse a multiply into that add. For ordinary finite vectors, the step can be written as:

```c
for (unsigned i = 0; i < N; ++i) {
    float in_gate  = sigmoid_lut(A0[i]);
    float keep     = sigmoid_lut(A1[i]);
    float proposal = tanh_lut(A2[i]);
    float out_gate = sigmoid_lut(A3[i]);
    float carried  = f32(state[i] * keep);
    float added    = f32(in_gate * proposal);
    state[i]       = f32(carried + added);
    hidden[i]      = f32(tanh_lut(state[i]) * out_gate);
    output[i]      = pack_s16(hidden[i], output_scale);
}
```

The two named activations are the existing table interpolators, not host `tanhf` or `expf`. The output helper multiplies by the caller's power-of-two scale, applies the sign-dependent half-unit bias, truncates and limits the result to the signed 16-bit range. The float state remains separate from those quantized output halfwords.

In an invented one-element case with old state 0.5, keep gate 0.5, input gate 0.75 and candidate 0.5, the new state is 0.625. The distinction between multiplying separately and fusing can be checked exactly: let old state be `0.75 + 2^-24`, keep gate `0.5 - 2^-25`, input gate 0.75 and candidate −0.5. The separate products round to 0.375 and −0.375, so the new state is zero. Fusing the first product with the already rounded second product would leave `2^-27 - 2^-49` instead. These values illustrate the arithmetic, not operating thresholds or audio measurements.

## Byte evidence

| Half-open unpacked range | Contents |
| --- | --- |
| `[0x0f2704, 0x0f2718)` | Run pointer, constructor diagnostic pointers and return word. |
| `[0x2073a8, 0x2073b5)` | Constructor's diagnostic label including its NUL. |

The pass adds 33 documented data bytes. The descriptor, display name and shared helper data are not counted again. Run `python3 -B analysis/verify_xip_lstm_operator.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_lstm_operator.py) pins the stock image, checks the local code and pointer witnesses, and evaluates the finite synthetic state cases without reading model weights or running firmware.
