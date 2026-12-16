# CP4 AAC: backend info view and ordinary PCM byte counts

English | [Русский](aac-pcm-info-bridge.ru.md) · [Local PCM adapter](aac-pcm-local-staging.md) · [SBC/AAC widening](sbc-aac-kernels.md)

Stock **1.1.0.90** CP4 uses two different views of the same AAC backend info. The PCM adapter writes a byte count from two full words, while the ordinary CP worker calculates its contribution from a local copy with narrower fields. This is the output side only. The backend beyond the two veneer targets is not inspected.

## Five copied fields

The worker calls the local helper at `0x0020140a`, targeting `0x00201a24`. The helper calls `0x00201948` at `0x00201a2e` to obtain the backend info pointer, then makes this local snapshot at `0x00201a34..0x00201a48`. All offsets are bytes; narrowing keeps the low bits.

| Backend info offset | Local snapshot offset | Store width | Confirmed local use here |
| --- | --- | ---: | --- |
| `0x00` | `0x00` | 32 bits | Zero/nonzero branch before block arithmetic. |
| `0x04` | `0x04` | 16 bits | Sample count used in the block count and the check against 1,024. |
| `0x08` | `0x06` | 8 bits | Other multiplicand, in the role of lane count for this calculation. |
| `0x14` | `0x08` | 32 bits | Copied; semantics not assigned here. |
| `0x20` | `0x0c` | 8 bits | Copied; semantics not assigned here. |

The last two copied fields are **not** the similarly located fields of the resident output prefix. The lane-count role does not identify a negotiated configuration, physical channel assignment or a backend option.

## A full-width adapter and a separate narrow worker

The [adapter](aac-pcm-local-staging.md) passes a halfword-slot capacity through `0x00201934` and then obtains the info pointer through the same `0x00201948` veneer. Its stores at `0x00201a94..0x00201aa0` use the full words at info +4 and +8. The ordinary worker instead loads a halfword and a byte at `0x00201416` and `0x0020141a`, respectively, in the nonzero snapshot branch. Its local byte contribution is based on those narrower values:

```text
adapter_bytes = low32(2 * info_word_at_4 * info_word_at_8)
worker_count = low16(info_word_at_4) * low8(info_word_at_8)
worker_bytes = worker_count * (4 if output_width == 24 and stream_width == 24 else 2)
```

The worker uses `0x00201420..0x00201428` for the two-byte count. When the [already documented widening conditions](sbc-aac-kernels.md) are met, `0x00201514` instead counts four bytes per contribution. The ordinary count check at `0x00201430` compares the narrowed sample count against 1,024. A zero first snapshot word takes `0x00201412 → 0x002014e0` and skips this per-block calculation and add, without assigning a semantic name to that first word.

For normal synthetic sample/lane counts 1,024/2, the arithmetic yields 4,096 bytes with two-byte representation, or 8,192 in the branch with four-byte representation. At 1,024/1 the two-byte result is 2,048. These fixtures do not establish which representation is used on hardware.

The worker adds its block count at `0x00201438`; the resident prefix's used-byte total is a separate halfword at +`0x12` (`0x00201470..0x00201478`, `0x002014ca..0x002014d0`). The call at `0x00201478` publishes the output and tests the returned status; the labelled diagnostic is associated with that call, not the decoder's input or sample count check.

## Checked file spans

The backend pointer chain is bounded at the stored odd Thumb addresses, not followed into ROM. The info path is `0x00201948 → 0x0035c030`; the output-stage call is `0x00201936 → 0x0035c038`. The local caller narrows that result to the low halfword at `0x0020193a`. These call boundaries are separate from the resident publication call.

| Half-open unpacked range | Bytes | Confirmed use |
| --- | ---: | --- |
| `[0x019bbc,0x019bc0)` | 4 | Odd target `0x00033671`, loaded by the info veneer. |
| `[0x019bc4,0x019bc8)` | 4 | Odd target `0x00033489`, loaded by the PCM-stage veneer. |
| `[0x02ca8c,0x02ca90)` | 4 | Diagnostic pointer `0x200104fc`, read at `0x00201482`. |
| `[0x050e74,0x050eaf)` | 59 | Referenced output-publication label, including its terminating NUL. |

This adds **71 typed bytes** without adding walker roots. The [checker](../analysis/verify_aac_pcm_info_bridge.py) pins the stock image, instruction anchors, literal addresses and nominal arithmetic. It does not execute the decoder.

```sh
python3 -B analysis/verify_aac_pcm_info_bridge.py unpacked.bin
```
