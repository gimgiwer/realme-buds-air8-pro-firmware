# Call DSP: module registry and preset routing

English | [Русский](voice-module-registry.ru.md) · [Call DSP presets](ram1-voice-dsp.md) · [Call audio](call-audio.md) · [Byte evidence index](byte-evidence.md)

Static evidence for stock firmware **1.1.0.90**. File spans are half-open offsets in the unpacked image. XIP instructions use the `0x0c018000` base; Main image data pointers use the `0x2c018000` base. CP-resident code has a separate instruction view, and the two CP method tables below are in CP slot 0's data view. No device or firmware was run.

## Where the voice samples go

Matching the **(stream, domain)** keys recovers dependencies that the preset order cannot show. The five logical inputs are not five identified microphones. The numbers below count ports, not calls or separately allocated buffers.

| Stage | What the stored rows connect |
| --- | --- |
| Input | [Scene analysis](xip-voice-scene-analysis.md) reads one of the five inputs. [Format conversion](xip-voice-format-conversion.md) reads all five and produces five float lanes. |
| Spectrum | [STFT analysis](xip-voice-stft-analysis-module.md) has five output lanes. [LEC](cp0-cross-spectrum-cancellation.md) reads them as **2, 0, 3, 1, 4**, counting from zero. Matching the ports by index would give the wrong order. |
| XIP and CP0 | [XIP module `0x000100`](xip-voice-route-buffers.md) exposes the same five inputs and one output as the [CP0 interface](cp0-voice-route-rows.md). Their output group words differ. This is a match of port keys and formats, not proof of a shared address. |
| Inside CP0 | The beamformer reads three of the five inputs. Noise suppression gets its three outputs **and all five original inputs**, not just the beamformer result. |
| Output | The single result `0x1101` in domain 1 feeds [inverse STFT](xip-stft-synthesis-lanes.md). In domain 0, `0x2309` feeds [Multi-EQ](xip-multi-eq-transitions.md), `0x2000` feeds [DRC](xip-call-drc-gain.md), and `0x1400` leaves this graph. |

The [graph checker](../analysis/verify_voice_route_graph.py) joins the stored rows directly. Run `python3 -B analysis/verify_voice_route_graph.py unpacked.bin --edges` for a tab-separated list. It counts a dependency for each matching input; the two views have separate boundaries. Neither the rows nor their display order prove a runtime schedule.

## Channel order at each callback

The [RAM1 handoff](ram1-voice-pcm-handoff.md) calls the four packed capture positions A, B, C and D. E is the separate pair source. These are local labels for logical planes. Delays, filtering and transforms can change the samples on each plane.

| Input to | Plane order | Why |
| --- | --- | --- |
| [Graph boundary](xip-voice-graph-interface.md) | A B C E D | The four near pointers precede the far pointer. The boundary keys are 1, 2, 0, 257 and 512. |
| Scene | C | Stream 0 in domain 0 is the third boundary entry. |
| Converter and analysis STFT | C A B E D | The converter requests keys 0, 1, 2, 257 and 512. Both modules pair port i with output K+i. |
| LEC | B C E A D | The spectral ports use indices 2, 0, 3, 1 and 4 from the analysis output. |

Use `python3 -B analysis/verify_voice_route_graph.py unpacked.bin --lanes` to reproduce this join. Beyond LEC, port order is not a one-to-one assignment of input sources to outputs.

The [XIP dispatch](xip-voice-process-order.md) and [CP0 dispatch](cp0-voice-frame-dispatch.md) are separate. On the checked handoff path the caller copies the available CP output **before** staging the next inputs. This explains why joining the keys alone cannot tell which frame supplied the returned result. The [workspace records](voice-workspace-sizing.md) describe requested sizes, not measured memory use.

## Two directories, not a processing chain

The plugin descriptor at file `0x2065d4` points to the initialized interface at `0x200cce04`. Its words **+0x24** and **+0x20** point to `0x2c21ee1c` and `0x2c21ee24`, respectively. Each target is a **(u32 count, pointer to u32 IDs)** pair. The first pair points to `0x2c21ee2c`, the second to `0x2c21ee44`. These pointers establish the directories' attachment to the plugin, not execution in directory order.

```text
directory_A = [0x010c00, 0x020000, 0x010b00, 0x010800, 0x031100, 0x042200]
preset_rows = [0x020000, 0x010c00, 0x031100, 0x042200, 0x010b00, 0x010800]
xip_setup   = [0x010c00, 0x000300, 0x010000, 0x020000,
               0x000100, 0x010010, 0x010b00, 0x010800]
cp_setup    = [0x031100, 0x042200]
directory_B = [0x000200]
```

The six RAM1 preset rows have the same IDs as directory A, but in a different order. The initializer at `0x002b2eb4..0x002b2ef6` walks the **12-byte preset rows**, not that directory: it passes each row's ID, payload pointer and size to interface method **+0x10** at `0x002b2ede`.

## Setup arrays and live-object lookup

The stock constructor at `0x0020771c` passes two separate arrays to `0x00207958`. The XIP pointer and **8** go into stack fields **+0x10** and **+0x14** at `0x002077de..0x002077f6`. The CP pointer and **2** go into **+0x20** and **+0x24** at `0x002077f8..0x002077fc`. On their respective setup paths, XIP `0x0c107c72..0x0c107c96` and CP `0x00207a98..0x00207ac4` copy **24 × count bytes**. The CP call at `0x00207af2` uses veneer `0x0020e110` to reach the same instance builder XIP calls directly at `0x0c107e58`: `0x0c107a44`. It loads each record's method pointer and ID, invokes the first method at `0x0c107a96` on the ordinary branch, and advances by **0x18** at `0x0c107b30`. The XIP placeholder ID `0x000100` has a null table pointer, but the branch at `0x0c107a8c` tests `(ID >> 4) == 0x10`, not that pointer. It skips the constructor and writes a null instance pointer at `0x0c107b4a`.

Interface method **+0x10** is the odd pointer `0x00207691`. Its forwarder at `0x00207e5c` tries the XIP instance first, then the CP instance only after a nonzero result from the first lookup/call. Both use the Thumb veneer `0x0020e0b0` to `0x0c107fe4`. The lookup compares requested ID to the instance record's ID at `0x0c108014..0x0c10801c`; on a match it takes the method **+0x08** from the instantiated object's table and jumps to it at `0x0c108030`. The setup order, preset submission order, and directory order are thus distinct. This does not establish a per-frame sample route or which stages processed a tested call.

The first three method-table words are create, process and configure for these six modules. Entries below are even instruction addresses; stored function pointers carry the Thumb bit.

| ID | Nominal module | Descriptor file offset | Method table (data view) | Create | Process | Configure |
|---|---|---|---|---|---|---|
| `0x010c00` | [Scene analysis](xip-voice-scene-analysis.md) | `0x206e48` | `0x2c21eccc` | `0x0c1071f8` | `0x0c107228` | `0x0c1075d8` |
| `0x020000` | LEC | `0x206e90` | `0x2c21ecb4` | `0x0c106a78` | `0x0c106994` | `0x0c106924` |
| `0x010b00` | [Multi-EQ](xip-multi-eq-transitions.md) | `0x206ed8` | `0x2c21ecc0` | `0x0c106f18` | `0x0c107004` | `0x0c107154` |
| `0x010800` | [DRC](xip-call-drc-gain.md) | `0x206ef0` | `0x2c21eb40` | `0x0c10524c` | `0x0c105310` | `0x0c105108` |
| `0x031100` | CP beamformer | `0x206d0c` | `0x2001e0cc` | `0x00205670` | `0x00205730` | `0x002056f0` |
| `0x042200` | CP noise suppression | `0x206d24` | `0x2001e410` | `0x002070c4` | `0x0020722c` | `0x002071c4` |

The [LEC trace](cp0-cross-spectrum-cancellation.md) follows the XIP process callback above into two CP kernels, reached by the calls at `0x0c106a14` and `0x0c106a2c`. This does not establish that either kernel ran during a specific call.

These XIP instances share a parent: `0x0c107a90` passes the same parent to each constructor, and scene `0x0c107210` and Multi-EQ `0x0c106f60` store it at instance **+0x04**. Scene reloads that pointer at `0x0c107230` and can write parent byte **+0x5e** at `0x0c10726a` or `0x0c10727e`. Enabled Multi-EQ reloads the same pointer and reads **+0x5e**, then **+0x5d** on the zero branch, at `0x0c107026..0x0c10702e`. The two modules therefore share a state field; the link alone does not establish same-block ordering or the physical scene.

## Stored record layout

The setup copy has six 32-bit words per record. The builder reads **+0x00** (method table) and **+0x04** (module ID) at `0x0c107a80`. The buffer-layout helper `0x0c1076dc` reads **+0x0c** and the **u16 at +0x10** as a pointer and a count of **10-byte** route descriptors. For the stored records with nonzero pointer and count, it clears the two working u16 counters **+0x12** and **+0x14** at `0x0c107712` and counts descriptors tagged **0** and **1** into them at `0x0c10771e..0x0c10773c`. The instance builder later reads both halfwords at `0x0c107aa4..0x0c107ab6`; the counts are not copied unchanged from the stored image. All ten stored counters and the u16 at **+0x16** are zero. The full semantics of **+0x08** and **+0x16** are not assigned here, and the pointed-to route arrays are not part of the annotated spans.

| Record file offset | Word +0x08 | Route pointer +0x0c | Route count u16 +0x10 |
|---|---|---|---:|
| `0x206e48` | `0x0000ffff` | `0x2c21f0ac` | 1 |
| `0x206e60` | `0x0000ffff` | `0x2c21f048` | 10 |
| `0x206e78` | `0x0000ffff` | `0x2c21efe4` | 10 |
| `0x206e90` | `0x0000ffff` | `0x2c21ef80` | 10 |
| `0x206ea8` | `0x00000000` | `0x2c21ef44` | 6 |
| `0x206ec0` | `0x0000ffff` | `0x2c21ef30` | 2 |
| `0x206ed8` | `0x0000ffff` | `0x2c21ef1c` | 2 |
| `0x206ef0` | `0x0000ffff` | `0x2c21ef08` | 2 |
| `0x206d0c` | `0x0000ffff` | `0x2c21ed98` | 6 |
| `0x206d24` | `0x0000ffff` | `0x2c21ed3c` | 9 |

## The separate input plugin

Directory B is the single ID `0x000200`, not the LEC ID `0x020000`. The separate RAM1 auxiliary header at file `0x00a4e4` points to one configuration row at `0x00a4d0` with that ID and size **0x34**. RAM1 code stores this header pointer at `0x002b2d06`; its ordinary callback case **0x25** copies the pair at `0x002b2c02..0x002b2c10` into the XIP setup fields **+0x168/+0x16c**. The XIP input-plugin constructor `0x0c108138` requests ID `0x000200` with the same size at `0x0c10816a..0x0c108174`. This is a separate lookup and method table `0x2c21ecd8` with process entry `0x0c1080a4`. See [Input plugin process](xip-input-plugin-process.md). The attached directory and the auxiliary configuration row match by ID; they are not the same object and neither says which physical input is active.

## Code and data spans

The checker types **284 new bytes**. It checks all ten descriptor records but claims only their previously unclassified portions; the first eight bytes of each of the four selected XIP records are covered by the individual module reports. Method tables and configuration rows serve as witnesses only.

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| `[0x206e1c, 0x206e24)` | 8 | Six-ID directory header |
| `[0x206e24, 0x206e2c)` | 8 | Single-ID directory header |
| `[0x206e2c, 0x206e44)` | 24 | Six module IDs |
| `[0x206e44, 0x206e48)` | 4 | Separate input-plugin ID |
| `[0x242da8, 0x242db0)` | 8 | Interface directory pointer pair |
| `[0x024a48, 0x024a4c)` | 4 | CP literal for XIP setup records |
| `[0x024a54, 0x024a58)` | 4 | CP literal for CP setup records |
| `[0x02b1e4, 0x02b1e8)` | 4 | CP setter veneer target, odd Thumb pointer |
| `[0x02b244, 0x02b248)` | 4 | CP instance-builder veneer target |
| `[0x206d0c, 0x206d24)` | 24 | CP beamformer setup record |
| `[0x206d24, 0x206d3c)` | 24 | CP noise-suppression setup record |
| `[0x206e50, 0x206e60)` | 16 | XIP scene setup record tail |
| `[0x206e60, 0x206e78)` | 24 | XIP setup record for ID 768 |
| `[0x206e78, 0x206e90)` | 24 | XIP setup record for ID 65,536 |
| `[0x206e98, 0x206ea8)` | 16 | XIP LEC setup record tail |
| `[0x206ea8, 0x206ec0)` | 24 | XIP setup placeholder |
| `[0x206ec0, 0x206ed8)` | 24 | XIP setup record for ID 65,552 |
| `[0x206ee0, 0x206ef0)` | 16 | XIP Multi-EQ setup record tail |
| `[0x206ef8, 0x206f08)` | 16 | XIP DRC setup record tail |
| `[0x02b284, 0x02b288)` | 4 | CP veneer target for XIP setup |
| `[0x02b314, 0x02b318)` | 4 | CP veneer target for the buffer-layout helper |

## Reproduce

```sh
python3 analysis/verify_voice_module_registry.py unpacked.bin
```
