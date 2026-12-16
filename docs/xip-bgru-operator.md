# Main XIP: B_GRU and the two time directions

English | [Русский](xip-bgru-operator.ru.md) · [Built-in operator lists](init-audio-state.md) · [Shared signed output converter](xip-add-operator.md)

The compiled `B_GRU` operator in **1.1.0.90** runs one pass forward and one backward over a local sequence. It keeps the float hidden state used for gate mixing separate from the signed halfwords fed into the next recurrent projection. No model file or weights are needed to distinguish these two forms of state.

## Descriptor and preparation

Register-all list index 5 at file `0x242dc4` points to the descriptor at `0x20727c`: ID `0x000e`, Thumb constructor `0x0c109009`, and the name `B_GRU`. The constructor at `0x0c109008` reads `0x0c10908d` from file `0x0f107c` and stores it at instance +0x44. The executable bodies are `[0x0c109008, 0x0c10907c)` and `[0x0c10908c, 0x0c10950e)`. The descriptor is absent from the separate four-pointer CP registration. The register-all list establishes compiled entries, not observed use.

Let H be the unsigned halfword at configuration +2 and T the unsigned halfword at +4, with the configuration pointer in instance +0x20. The constructor requests two buffers of 12 × H × T bytes and one of 4 × H bytes, with alignment argument 16. It stores their pointers at instance +0x24, +0x28 and +0x2c, respectively. It then accepts exactly eight at the halfword field +0x14, otherwise joining the diagnostic return `0x80000010`. The count check occurs **after** the allocation calls.

## Sequence layout and initial state

The run callback uses view 0 for input and the last 20-byte view for output. It adds the two offsets in each view and scales that sum by the high byte of the associated format word before adding the buffer base. The signed output words form rows of **2H halfwords**. For positive H and T, the forward direction writes the first H positions of each row, from time 0 to T−1. The reverse direction starts at the second half of time T−1, at halfword offset `H + 2H*(T−1)` from the adjusted output base, and writes the second half of each row down to time 0.

Each direction first projects the input sequence into a 3H-by-T float working array through the local projection veneer at `0x0c1b5890`. It clears the first output slice for that direction (2H bytes) and the separate hidden float vector at instance +0x2c (4H bytes). The first recurrent projection uses the zeroed output slice. In the later iterations, the projection receives the previous emitted halfword slice, and the gate mix still reads the separate float hidden vector. The direction-specific projection operands are used as supplied; this is not a description of their values or of the model package.

For H=2 and T=3 the forward stores begin at halfword offsets 0, 4 and 8. The reverse stores begin at 10, 6 and 2. A new emitted slice does not overwrite that row's other direction.

## Local gate mix and output conversion

The first two H-element slices of the input and recurrent projections are added before the local sigmoid lookup. Call their gate results r and z. The third recurrent slice is multiplied by r before adding the third input slice; the local tanh lookup processes that sum. Closely related sigmoid and tanh helpers are documented in the [initializer notes](init-audio-state.md).

```c
// Each expression operates elementwise on H-element slices.
r = sigmoid_lut(f32(input0 + recurrent0));
z = sigmoid_lut(f32(input1 + recurrent1));
candidate = tanh_lut(f32(input2 + f32(r * recurrent2)));
hidden = fmaf(z, hidden, f32(f32(1.0f - z) * candidate));
output = sat_i16(trunc_s32(sign_bias(f32(hidden * output_scale))));
```

The hidden-state helper at `0x00202978` computes the complement and its multiply separately, then fuses the old-state contribution. The output scale is the float conversion of `1 << (15 - out_frac)` for the ordinary representable settings; out_frac is the signed halfword at output buffer descriptor +0x10. The shared converter at `0x00201b44` applies a sign-dependent half-unit bias, truncates toward zero, saturates to signed 16 bits and writes a halfword. This rounds exact representable half-unit ties away from zero. It does not feed the rounded result back into the stored **float** state; it feeds the **next projection** through the emitted halfwords.

In a synthetic single-element example, r=z=0.5, the recurrent third value is 2 and the input third value is −1. The candidate argument is zero, so the candidate is zero. With previous hidden +0.25 or −0.25, the new hidden is +0.125 or −0.125. With scale 4 the emitted values are +1 and −1, respectively. These inputs are arithmetic examples, not observations of the earbuds.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x0c10900c..0x0c109012`, `0x0c109014..0x0c109068` | Run pointer installation, allocation sizes and exactly-eight count check. |
| `0x0c109182..0x0c1091a4`, `0x0c109354..0x0c1093a2` | Two directional projections and separate halfword/float initial clears. |
| `0x0c1091da..0x0c109232`, `0x0c1092ba..0x0c1092e0` | Forward recurrent projection, gate order, encoded output and positive stride. |
| `0x0c109382..0x0c1093ac`, `0x0c1093e4..0x0c10944e`, `0x0c1094de..0x0c109500` | Initial reverse offset, same gates, later negative time stride. |
| `0x00202a44..0x00202a50`, `0x00201c30..0x00201c54` | Separate complement multiply before fused hidden-state update, then signed output conversion. |

## Local literals

| Half-open unpacked range | Content |
| --- | --- |
| `[0x0f107c, 0x0f108c)` | Run pointer, two diagnostic pointers and count error word. |
| `[0x20726c, 0x207279)` | Constructor diagnostic name `op_gru2_init` and its terminating NUL. |

These two ranges add 29 typed bytes. The descriptor and operator name were mapped separately. Reproduce with `python3 -B analysis/verify_xip_bgru_operator.py unpacked.bin` (Capstone 5). It only reads the pinned image and checks synthetic arithmetic without running firmware.
