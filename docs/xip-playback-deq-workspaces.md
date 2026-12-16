# Playback dynamic EQ: local workspaces and scale seeds

English | [Русский](xip-playback-deq-workspaces.ru.md) · [Preset layout](xip-audio-tail.md#three-band-software-dynamic-eq) · [Output biquad](upper-ram-deq-output-biquad.md) · [Gain update](xip-dynamic-eq-gain-update.md)

Stock **1.1.0.90** creates a local software dynamic-EQ object, one shared float frame buffer and two independent zero-filled buffers per configured internal lane. The three stored design bands and the configured lane count are different inputs. These are direct local allocation requests, not measured memory use or evidence of active processing.

See also: [Dynamic EQ: analysis filters and shared history](xip-deq-analysis-band-constructor.md).

## Object, shared frame and per-lane arrays

Main playback setup at `0x0c1a3ada..0x0c1a3af4` passes the existing preset pointer, calls `0x0c0de610` and stores its result in the [playback setup record](ram2-playback-eq-lane-adapter.md) at +0x10. In that constructor, C is the object, N is the incoming frame count and L is the configured lane count. Stores at `0x0c0de62a` and `0x0c0de62e` give C+4 the rate, C+8 the count N, C+0xc the width and C+0x10 the count L. The lane loop does not use the band count at C+0x140.

| Direct request | Size (bytes) | Stored result |
|---|---:|---|
| Object at `0x0c0de620` | 692 | C, returned to setup |
| Shared frame at `0x0c0de662` | 4 × N | C+0x24c, reused by [analysis and filtering](upper-ram-deq-band-analysis.md) |
| State at `0x0c0de678` | 4 × 24 = 96 per lane | C+0x208+12j |
| Coefficients at `0x0c0de686` | 4 × 30 = 120 per lane | C+0x20c+12j |

The per-lane requests are separate allocations via `0x0c0ddf10`. It multiplies its arguments and, on success, fills exactly the requested span with zero at the call at `0x0c0ddf2e`. The plain size-request helper `0x0c0ddf5c` used for the object and frame does not itself call that fill. The loop bound and descriptor stride follow `0x0c0de68e..0x0c0de698`. For the output kernel, C+0x204 starts the first descriptor `[section_count, state_ptr, coeff_ptr]`. A section uses four state words and five coefficient words, so the two arrays have room for six such sections; the three stored bands are not six active sections.

For synthetic N=240 and L=2 these requests total **692 + 960 + 2 × (96 + 120) = 2,084 bytes**, excluding allocator overhead and other playback objects. The constructor does not allocate another 960-byte frame for the second lane. The destructor at `0x0c0de760` releases shared scratch first, then each lane pair in ascending lane order (state before coefficients), then C. Playback teardown reads the EQ slot and calls the destructor at `0x0c1a3b64..0x0c1a3b66`, then clears that same slot at `0x0c1a3b70`.

## Scale factors, not another band preset

The constructor loads binary32 **10.0** at `0x0c0de69c` and fills six consecutive scale slots from C+0x284 through C+0x298 (`0x0c0de6a6..0x0c0de6ba`). These are the factors entering the [coefficient-input update](xip-dynamic-eq-gain-update.md#gain-history-versus-coefficient-builder-input) at `0x0c0deb48`, not the independent requested gain of 10 in the three preset bands. After preparing the supplied preset, it scans only the configured band count at `0x0c0de6ee..0x0c0de720`, putting 1 in C+0x29c if all scanned factors are zero and 0 otherwise. C+0x29c is distinct from the separate active flag C+0x2a0.

The local finite updater `0x0c0de79c` walks that active prefix. It only replaces a slot for a value in the closed interval **[−10, +10]** at `0x0c0de7b8..0x0c0de7de`; out-of-range values leave their old factors in place. It then tests the stored prefix, not its input array, and refreshes the same indicator at `0x0c0de7e8..0x0c0de80c`. With three active bands, input [−10, 0, +10] replaces all three factors and leaves the indicator clear. Following that with two zeros and the next binary32 value above +10 keeps the third slot at +10 and the indicator clear. Three zeros then set the indicator, even though the unused slots still contain 10. These are static arithmetic examples.

## Checked file spans

These **24 bytes** are six exact little-endian operand words, directly loaded:

| Half-open file span | Representative load | Value |
|---|---|---|
| `[0x0c5f0c,0x0c5f10)` | `0x0c0ddf00` | `0x200de274` |
| `[0x0c5f50,0x0c5f54)` | `0x0c0ddf18` | `0x200de274` |
| `[0x0c5f7c,0x0c5f80)` | `0x0c0ddf60` | `0x200de274` |
| `[0x0c6758,0x0c675c)` | `0x0c0de69c` | `0x41200000` |
| `[0x18bb30,0x18bb34)` | `0x0c1a3ada` | `0x2c253270` |
| `[0x18bbb4,0x18bbb8)` | `0x0c1a3b52` | `0x200ce120` |

The three verified terminal calls at `0x0c0ddf4a`, `0x0c0ddf76` and `0x0c1a3baa` end in the established no-return veneer `0x0c1b60c0`. Treating only those callsites as terminal removes **16** false instruction-candidate bytes in `[0x0c5f4e,0x0c5f52)`, `[0x0c5f7a,0x0c5f7e)` and `[0x18bbae,0x18bbb6)`. No new root is added, and the neighboring words and padding do not enter these annotations.

```sh
python3 analysis/verify_xip_playback_deq_workspaces.py unpacked.bin
```
