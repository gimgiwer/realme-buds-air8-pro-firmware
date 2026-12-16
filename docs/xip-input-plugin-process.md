# Main XIP: input plugin delay, HPF and scaling of working samples

[Русский](xip-input-plugin-process.ru.md) · [Existing HPF preset and coefficient analysis](xip-peripheral-literals.md#input-plugin-high-pass-filter)

The compiled input plugin first transfers whole sample blocks with an optional delay, then applies per-lane high-pass filtering and gain in place. Its matched binary32 and signed-halfword cases use different output scaling. This static trace does not establish a physical microphone assignment, active configuration or device result.

See also: [Voice sample format conversion](xip-voice-format-conversion.md).

## Linked method table and working blocks

The known table at file `0x206cd8` holds constructor `0x0c108139` and process `0x0c1080a5` (odd Thumb pointers). The audio-graph setup loads `0x2c21ecd8` at `0x0c107d4e`, stores the table pointer, and calls its first entry at `0x0c107ddc`. The plugin constructor installs the same pointer at `0x0c1081b2`. These words were already recorded; neither neighboring bytes nor uncalled methods are needed for this trace.

Let A, B and C be the words stored at plugin object +0x14, +0x18 and +0x1c. Each element of the process's descriptor list is a pointer; each descriptor supplies its sample pointer at +0x08. The frame length N comes from the same shared halfword at +0x48 in all three loops.

| Step | Ordinary sample data flow |
| --- | --- |
| Transfer, `0x0c1080d6..0x0c1080ee` | For i from 0 to A−1, transfer from descriptor i into A+i through a separate delay object from plugin +0x0c. |
| First HPF group, `0x0c1080f6..0x0c108114` | Process B descriptors starting at A in place, using the filter pointers at plugin +0x08. |
| Second HPF group, `0x0c108118..0x0c108134` | Process C descriptors starting at A+B in place, using the separate filter pointers at +0x10. |

The transfer at `0x0c105070` computes the byte count as N times the high byte of its format halfword. The zero-delay case goes directly to the copy at `0x0c1050ac`. For a positive delay, the constructor `0x0c105010` allocates a zeroed ring for N+D samples and initially accounts for D samples. The worker appends one full block at `0x0c10508e` and reads one full block from the older end at `0x0c10509c`; the ring helpers split the transfers at wrap. Thus a synthetic delay of two samples sends input blocks (1, 2, 3) and (4, 5, 6) to (0, 0, 1) and (2, 3, 4), before filtering.

## Gain and the returned exponent

The constructor calls the existing HPF setter `0x0c1065d8` from `0x0c108258` and `0x0c1082c6`. The setter computes the gain before selecting the preset sections; its log and exp calls are consistent with nominal `10^(g/20)`. Mode 0 therefore skips the section loop, **not** the gain. The matched-format calls to `0x0c1066ac` put the working block in scratch, pass it successively through the selected sections, then scale it. The next table describes these two matched input/output kinds, without generalizing to alternate format combinations.

| Matched format | Final sample step |
| --- | --- |
| `0x0403` (binary32) | At `0x0c10684a..0x0c10685e` multiply each filtered value by gain and store binary32. Return 0. |
| `0x0200` (signed halfword) | Widen signed halfwords at `0x0c106762..0x0c106774`. The HPF setter enables the block-scaling path: multiply by gain, apply a signed half-unit bias, truncate, choose one block shift, and write signed-saturated halfwords. Return the signed shift. |

In the signed-halfword case, the mask in `0x0c106874..0x0c1068a6` XORs each converted integer with its sign mask, then ORs the resulting nonnegative words. This tests the leading bit of the combined **x or bitwise not x**, not the peak absolute input sample or the RMS level. The bounded shift logic at `0x0c1068a8..0x0c106914` is equivalent to the following for ordinary finite, representable inputs. The scale store in the enclosing plugin is at descriptor +0x12, as a halfword at `0x0c108114` or `0x0c108134`. The process itself returns 0 at `0x0c1080d0`.

```c
// x is one lane after its optional HPF sections; arithmetic is binary32.
uint32_t mask = 0;
for (int i = 0; i < N; ++i) {
    float z = gain * x[i];
    q[i] = trunc_s32(z + (z > 0.0f ? 0.5f : -0.5f));
    mask |= ((uint32_t)q[i]) ^ ((q[i] < 0) ? UINT32_MAX : 0u);
}
int e = mask ? max(13 - floor_log2(mask), -10) : 0;
for (int i = 0; i < N; ++i)
    out[i] = sat16(e >= 0 ? left_shift_s32(q[i], e) : asr32(q[i], -e));
descriptor_exponent = (int16_t)e;
```

With the sections skipped and a synthetic gain of 0.5, binary32 values (−8, 6) become (−4, 3) with exponent 0. Signed-halfword values (6, −10) instead give integers (3, −5), shift +11, and stored halfwords (6144, −10240). The exponent records that local representation change; these are not device-level gain observations.

## Checked file spans

| Half-open unpacked range | Direct witness |
| --- | --- |
| `[0x0ee408,0x0ee40c)` | Word `0x55555556` loaded at `0x0c106308` for the biquad's groups-of-three loop. |
| `[0x0efee0,0x0efee4)` | Table pointer `0x2c21ecd8` loaded at `0x0c107d4e` to construct the plugin. |

These add 8 bytes; the method pointers and preset literals stay in their existing map entries. Run `python3 -B analysis/verify_xip_input_plugin_process.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_input_plugin_process.py) checks the pinned instructions and data, plus synthetic delay and scaling examples, without executing firmware.
