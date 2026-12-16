# CP0 voice route rows and the nominal beamformer-to-NS graph

English | [Русский](cp0-voice-route-rows.ru.md) · [Module registry](voice-module-registry.md) · [Call DSP presets](ram1-voice-dsp.md) · [CP0 code](cp0-code.md)

Static evidence for stock firmware **1.1.0.90**. The report follows fixed local audio rows, not a file parser or a live audio trace. Keys below are integers used to connect buffers; no physical microphone, wireless stream, or active runtime route is inferred.

See also: [CP0 voice frame handoff and worker order](cp0-voice-frame-dispatch.md).

See also: [CP0 beamformer phase vector](cp0-beamformer-phase-vector.md).

## Which rows the builders read

Stock CP setup at `0x002077ea..0x002077fc` passes a six-row interface header at flash pointer `0x2c21edd4` followed by the two module records at `0x2c21ed0c`. The interface header points to `0x2c21ede0`. The module records select beamformer **0x031100**, table `0x2c21ed98`, count 6, and noise suppression (NS) **0x042200**, table `0x2c21ed3c`, count 9. After copying the records locally, the setup calls the interface direction counter via `0x00207ad6`, the buffer-layout builder via `0x00207ae2`, and the per-module builder via `0x00207af2`. These are construction steps, not the per-frame execution sequence.

Each row is **10 bytes**. The first byte is a direction tag, and the second byte is zero in these rows. The four following little-endian halfwords are:

| Field | Role on this path |
|---|---|
| +2, key | Compared against the first halfword of a candidate buffer descriptor. |
| +4, domain | Compared against the descriptor's second halfword. Numeric domain 1 also selects the length at context +`0x50` for these module outputs, versus +`0x4c` in the other branch. |
| +6, format | Copied into the new buffer descriptor together with key and domain. All rows here have `0x0804`; this is **not** a third equality test in the descriptor lookup. |
| +8, group | For module producer rows, passed through to the buffer descriptor at +`0x14`. A nonzero group uses the largest byte request in that group to allocate one shared block; a zero group takes the individual buffer path. |

In the interface, tag 0 counts ingress and tag 1 counts egress at `0x0c1076c2..0x0c1076d4`. In each module, the same tag values count input and output rows at `0x0c10771e..0x0c10773c`. The layout builder seeds descriptors from interface ingress, then installs module producers at `0x0c1077fe..0x0c10784e`. The shared lookup at `0x0c107610` returns the first matching **(key, domain)** pair; if capacity allows and there is no match, it allocates a descriptor and copies the first six bytes starting at the key. It does not revise an existing descriptor's format or group on a key match. The instance builder binds ordered module slots by that same pair at `0x0c107ae0..0x0c107b14`. The interface egress lookup at `0x0c1078b0..0x0c1078e2` also binds an existing descriptor by this pair.

Group allocation is an implementation detail of the builder: it derives byte count from format high byte × selected element count at `0x0c10793a..0x0c107944`, takes the per-group maximum at `0x0c10791c..0x0c10792a`, then installs pointers at `0x0c107998..0x0c1079a8`. The stored interface egress group word is not a request for a separate allocation in that lookup.

## Exact rows in order

These are all 21 rows. Domain is **1** and format is **0x0804** throughout. Keys and corresponding groups are listed in file order within each tag.

| Table | Tag | Ordered keys | Corresponding groups |
|---|---:|---|---|
| CP interface | 0 | `0x0400`, `0x0402`, `0x0403`, `0x0406`, `0x040f` | 0, 0, 0, 0, 0 |
| CP interface | 1 | `0x1101` | 4 |
| Beamformer | 0 | `0x0400`, `0x0402`, `0x0403` | 0, 0, 0 |
| Beamformer | 1 | `0x0800`, `0x0802`, `0x0805` | 1, 2, 3 |
| NS | 0 | `0x0800`, `0x0802`, `0x0805`, `0x0400`, `0x0403`, `0x0406`, `0x0402`, `0x040f` | 0, 0, 0, 0, 0, 0, 0, 0 |
| NS | 1 | `0x1101` | 4 |

Thus the beamformer consumes three of the five interface inputs. NS receives **all five ingress keys again**, alongside the beamformer's three outputs. This is not a single serial wire: the original buffers are also addressable by NS. The NS result matches the interface's one output. The three groups attached to beamformer outputs are distinct from the final group 4.

The separate XIP module ID `0x000100` has the same six ordered **(tag, key, domain, format)** tuples (file `0x206f44`). Its result row at `0x206f76` has group **0**, not CP group **4**. This is format and key agreement at the local handoff, not full byte equality or proof of a shared address across cores. The XIP instance builder goes past construction for this ID at `0x0c107a84..0x0c107a8c` because `ID >> 4` equals `0x10`; the descriptor does not name a separate DSP body.

Two ordinary process callbacks cross-check the slot order. When its own processing control is disabled, beamformer callback `0x00205730` reads the six bound pointers and copies input slots **0, 2, 1** into output slots **3, 4, 5**, respectively. The three data moves are at `0x0020576e`, `0x00205778` and the branch from `0x00205782` to the shared copy call at `0x002057e6`. In the corresponding NS branch at `0x0020722c..0x00207254`, input slot **3** (key `0x0400`) is copied into output slot **8** (key `0x1101`). These are local alternatives shown by the binary, not measured production audio behavior.

## Byte evidence

| Half-open unpacked range | Contents |
|---|---|
| `[0x024a50,0x024a54)` | Stock CP setup's interface-header pointer. |
| `[0x206d3c,0x206d96)` | Nine NS rows. |
| `[0x206d98,0x206dd4)` | Six beamformer rows. |
| `[0x206dd4,0x206ddc)` | Interface row pointer and count; the following word is not included. |
| `[0x206de0,0x206e1c)` | Six CP interface rows. |

The checker verifies **222 data bytes** and the existing call/binding instructions. It leaves the two-byte gap between the module arrays and the word after the interface count unclassified. The XIP rows are comparison witnesses, not part of this byte count.

```sh
python3 analysis/verify_cp0_voice_route_rows.py unpacked.bin
```
