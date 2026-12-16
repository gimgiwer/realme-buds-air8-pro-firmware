# CP1 SBC: PCM work record and output-prefix fields

English | [Русский](sbc-pcm-work-record.ru.md) · [Earlier SBC/AAC setup](sbc-aac-data.md) · [Local PCM widening](sbc-aac-kernels.md) · [Separate CP4 AAC path](aac-pcm-info-bridge.md)

Stock **1.1.0.90** CP1 hands the SBC output description across a local RAM3 wrapper. The output pointer is forwarded and a 16-bit count crosses the wrapper in both directions. The CP separately takes a 12-byte info snapshot and copies its third word at reduced width into the resident output prefix. The reconstruction stops at the ordinary output boundary, not inside the ROM backend.

## The PCM work record crosses the local wrapper

The call at `0x002012a6` forwards the CP worker's r7 work record as its third argument. The wrapper at `0x0035e83c` retains that argument and stages the following fields. Stack offsets are relative to the wrapper after its own frame allocation.

| Work record field | Local action | Exact witness |
| --- | --- | --- |
| +`0x00`, word | Copy output buffer pointer to stack +`0x1c`. | `0x0035e872`, `0x0035e87a` |
| +`0x04`, halfword | Copy the unsigned-loaded scalar to a word at stack +`0x04`; no further meaning assigned. | `0x0035e886`, `0x0035e88c` |
| +`0x06`, halfword | Copy the count to stack +`0x1a`; after the opaque call, copy that halfword back to work +`0x06`. | `0x0035e87c`, `0x0035e882`, `0x0035e8ae`, `0x0035e8b6` |

The stack argument at +`0x00` points to the local record beginning at stack +`0x18` (`0x0035e88e..0x0035e890`). A separate argument at stack +`0x08` points to stack +`0x20`, where `0x0035e892..0x0035e89c` copies the [already mapped eight defaults equal to 1.0](sbc-aac-data.md). That is another argument, not the PCM data itself. The call at `0x0035e8aa` reaches the veneer at `0x0035c000`. The local wrapper reads its count from the stack halfword afterwards; the backend's status register is not the count.

## Info snapshot and count accumulation are separate

At `0x002012ce`, CP calls `0x0035e818` to copy **three words** from state +`0x14e8` to the CP stack beginning at +`0x14`. The third arrives at stack +`0x1c`. The load-and-store pair `0x002012e2..0x002012e4` writes only its low halfword to output prefix +`0x10`, separately from the halfword increment at prefix +`0x12` and the resident helper's returned halfword at +`0x14`. These stores do not identify the three backend words by name. The [separate XIP prompt-rate consumer](xip-prompt-rate-config.md) uses byte 1 of the same copied view; its helper coverage is not counted again here.

CP reads work +`0x06` at `0x002012f6`. On the ordinary non-widening path, the block count contributes to the used-byte halfword at prefix +`0x16` (`0x0020138c..0x00201390`, `0x002013ce..0x002013d4`). The [existing widening report](sbc-aac-kernels.md) describes the separate branch that doubles the count. The CP publisher at `0x00201392` tests status separately; its referenced diagnostic concerns output publication, not that info snapshot.

A synthetic returned count of 512 added to 256 already-used output bytes gives 768 in prefix +`0x16`. An independently supplied third snapshot word of 1,024 goes to prefix +`0x10`, not into that sum. This is ordinary host arithmetic, not an observed block or a negotiated playback format.

## Checked file spans

| Half-open unpacked range | Bytes | Confirmed use |
| --- | ---: | --- |
| `[0x019b8c,0x019b90)` | 4 | Odd target `0x000324e9` loaded by the PCM-stage veneer. No traversal into ROM. |
| `[0x01c514,0x01c518)` | 4 | Pointer `0x200c5adc` loaded at `0x0035e88a` to the existing unity defaults. |
| `[0x02bce4,0x02bce8)` | 4 | Diagnostic pointer `0x200104cc` read at `0x0020139e`. |
| `[0x050bc4,0x050bf9)` | 53 | Referenced SBC output-publication label, including its terminating NUL. |

This adds **65 typed bytes** without adding walker roots. The previously typed unity defaults `[0x017564,0x017584)` are not counted again. The [checker](../analysis/verify_sbc_pcm_work_record.py) pins the stock image, effective loads, and nominal arithmetic without executing the decoder.

```sh
python3 -B analysis/verify_sbc_pcm_work_record.py unpacked.bin
```
