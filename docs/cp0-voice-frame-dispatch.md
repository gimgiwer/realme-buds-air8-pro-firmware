# CP0 voice frame dispatch and local handoff

English | [Русский](cp0-voice-frame-dispatch.ru.md) · [Call plugin entries](cp0-code.md) · [CP0 route rows](cp0-voice-route-rows.md) · [XIP process helpers](xip-voice-process-order.md)

Static evidence for stock firmware **1.1.0.90**. The report follows the ordinary local process and co-process calls, not external transport or a live timing trace. Execution addresses use the CP0 slot-0 view unless otherwise indicated.

See also: [CP0 voice modules: objects and callback binding](cp0-voice-module-construction.md).

See also: [CP0 voice: input tags, frame length and transform size](cp0-voice-init-geometry.md).

## Main entry and the five PCM input positions

The call plugin's main method at table +8 is `0x00207698`, distinct from its co-process method at +12. The main entry compares the supplied per-frame length to the saved length at +`0x48` of the view returned by `0x00207eb8` (XIP context +`0x4c`) at `0x002076ae..0x002076b4`. On mismatch it returns `0x80000010`. Otherwise it checks the first four near-input pointers, the first far pointer and the first output pointer (and their three list pointers). The null-pointer branch returns `0x80000200`. It copies the four near pointers unchanged to stack positions 0–3, appends the first far pointer at position 4, and passes that vector, the original output list and the length to `0x00207be8` at `0x002076ea`.

| Position | Argument source | Nominal XIP PCM key |
|---:|---|---|
| 0 | Near list index 0 | `0x0001` |
| 1 | Near list index 1 | `0x0002` |
| 2 | Near list index 2 | `0x0000` |
| 3 | Near list index 3 | `0x0101` |
| 4 | Far list index 0 | `0x0200` |

The order follows the stock XIP interface header at file `0x2070b8` and its rows at `0x2070c4`, selected by the PC load at `0x002077da`. It is not the numeric order of keys in the format converter's separate module table. The one external output row at `0x2070f6` has key `0x1400`. The near/far labels above describe the call arguments, not physical channels.

The main worker increments the XIP working context's visit counter at `0x00207c00..0x00207c0a`. At `0x00207c0e..0x00207c2e` it writes one 12-byte work record per ingress slot to the array at context +`0xb4`: sample pointer, length, shared format halfword, then zero exponent. The count used by the loop is the halfword at +`0xac` (five in the stock interface), not an implicit six-row read. Its helper call at `0x00207c32` reaches `0x0c1079ec`, which installs the records into the bound ingress descriptors. The final output-record loop uses the count at +`0xb8` and array at +`0xc0` (one in the stock interface), writing destination pointer, length and format before calling `0x0c107efc` via `0x00207d8c`. The output helper, including any format conversion, is described in the companion XIP report.

## The local XIP loop and the CP placeholder

The local loop indexes the XIP instance-pointer list at context +`0xa8` from zero, bounded by the stored count at +`0xa4`. For a non-null instance, `0x00207c6e` supplies the instance and its ordered port vector. The call at `0x00207c52` uses the instance method table's +4 process entry. A nonzero return goes to the local module failure branch rather than moving to the next module. The final output assembly path is still reached by that error branch; this does not guarantee a fresh output buffer.

The [ID `0x000100` placeholder](xip-voice-route-buffers.md) has a null instance, but retains bound port descriptors. The ordinary main loop's null-instance branch uses those five ingress and one egress slots in the following order when the handoff is admitted:

1. At `0x00207cd2` it copies **existing** egress samples through the shared helper from CP context +`0xbc` to the XIP placeholder output.
2. At `0x00207d00` it copies samples from the XIP placeholder inputs into the bound CP ingress buffers from CP context +`0xb0`, in index order.
3. At `0x00207d40` it calls the work-submission callback. It advances the XIP loop only along the admitted continuation.

Both copy loops are also bounded by the corresponding CP interface count. Both call the same `0x0020e190` veneer to `0x0c106d7c` and pass destination first. The ordinary copy path checks descriptor agreement and copies the scale halfword with the samples when the buffer pointers differ; the caller does not check the copy helper's return in these loops. The ordering above establishes that the existing outgoing samples are read **before** the new ingress is staged and submitted. It does not establish how many frames elapsed, exact buffering latency, or that a call completed on hardware.

## Where the beamformer and NS run

The nominal CP callbacks are not invoked by the main loop's ordinary `0x00207c52` call. The [existing RAM1 work wrapper](cp-resident-data.md) reads call-plugin table +12 at `0x002b2ff0` and calls it at `0x002b2ff4`. That method is `0x00207694`, which tail-branches to the CP module loop at `0x00207e00`. This loop takes CP context from handle +8, increments its own visit counter at +`0x44` and reads separate list/count fields +`0xa8`/+`0xa4`. At `0x00207e28..0x00207e30` it loads the instance and its port vector, reads process method +4, and calls it.

For the stock two-record CP list, [setup retains the passed order](voice-module-registry.md): beamformer `0x031100` first (method `0x00205730`), NS `0x042200` second (method `0x0020722c`). With both instances present, NS is reached only if the beamformer returns zero. The first nonzero module result logs that module ID at `0x00207e3a..0x00207e40` and returns the status locally. A missing handle or CP context results in `0x80000010`. The RAM1 wrapper writes zero after the normal method call returns; this trace does not infer propagation of the internal module error through higher layers.

## New byte evidence

The following half-open file ranges add **44 bytes**. The two process methods and module routines were previously grounded; the report does not count them as new roots.

| Unpacked range | Confirmed use |
|---|---|
| `[0x024834,0x024844)` | Two entry diagnostic pointers and two status words loaded by `0x002076f4..0x00207706`. |
| `[0x024f14,0x024f18)` | XIP module process failure diagnostic pointer, load `0x00207da6`. |
| `[0x024f1c,0x024f20)` | Main worker invalid-context status word, load `0x00207dc0`. |
| `[0x024f7c,0x024f84)` | CP module failure diagnostic pointer and invalid-context status, loads `0x00207e3c` and `0x00207e4e`. |
| `[0x02b2c4,0x02b2c8)` | Copy veneer pointer `0x0c106d7d`, load `0x0020e192`. |
| `[0x02b344,0x02b348)` | Ingress helper pointer `0x0c1079ed`, load `0x0020e212`. |
| `[0x02b364,0x02b368)` | Egress helper pointer `0x0c107efd`, load `0x0020e232`. |

```sh
python3 analysis/verify_cp0_voice_frame_dispatch.py unpacked.bin
```
