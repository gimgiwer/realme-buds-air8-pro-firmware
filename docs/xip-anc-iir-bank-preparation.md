# Main ANC IIR: staged banks and identity padding

English | [Русский](xip-anc-iir-bank-preparation.ru.md) · [Nine initialized coefficient banks](xip-audio-tail.md#nine-anc-iir-defaults)

Stock **1.1.0.90** distinguishes the selected bank, a pending copy, a working copy and the padded coefficient array. The mask for updating the pending copy is not the same as the grouping of the later copy into the working bank. This report stops at local memory preparation: neither a prepared bank nor a proposed mode change proves that the filters ran on the earbuds.

See also: [ANC mode records and presence masks](xip-anc-mode-records.md).

## From selected bank to working prefixes

The observed selector calls use the existing nine-bank table for rate selector value **50,781**. The mode-comparison helper at `0x0c0f8240` copies the old and new records separately, then compares their fields in the order +`0x10`, +0, +4. When both indices for a changed field are present (neither is the absent sentinel `0xff`), its checked calls pass the new index with mask **4** for +`0x10`, **1** for +0 and **10** for +4 (`0x0c0f830c/0x0c0f82e0/0x0c0f82fe`). This describes those changed-field branches, not the behavior of all 14 mode records or all transitions.

For an observed staging request, the four bit values **1, 2, 4, 8** select source prefixes at offsets **0, `0x2a8`, `0x550`, `0x7f8`** of the coefficient record. The calls at `0x0c0b0c8a/0x0c0b0dc4/0x0c0b0cba/0x0c0b0cf4` copy exactly **`0x154` bytes** per selected group to the same offsets in the pending bank at `0x200da2dc`.

The following local copy groups are **1+4** and **2+8**. In the checked immediate branch, the code tests `mask & 5` and `mask & 0x0a`, respectively, plus a separate busy byte for each pair (`0x0c0b0d08..0x0c0b0d18` and `0x0c0b0d40..0x0c0b0d50`). If the pair is eligible, it copies **both** pending prefixes of that pair, each still `0x154` bytes, to the same offsets in the working bank at `0x200d983c` (`0x0c0b0d30/0x0c0b0d3c/0x0c0b0d68/0x0c0b0d74`). For example, a mask of 4 updates only prefix 4 at the first stage; the immediate copy for pair 1+4 transfers both pending prefixes, so it does not fetch another prefix from the newly selected source bank. Other scheduling paths are outside this trace.

## Capacity, truncation and padding

The six checked calls to the software builder `0x0c0aeeb4` take those four working prefixes as sources. They request output capacities **5, 8, 8, 5**, in bit order 1, 2, 4, 8 (`0x0c0af520/0x0c0afc92/0x0c0af78a/0x0c0afa50/0x0c0af1dc/0x0c0b0164`). Capacity **K** is an argument, not the section count stored in the initialized coefficient bank.

With ordinary positive K and source halfword **N** at +6, the builder copies the first **min(N,K)** 24-byte sections from +8. It pads later sections up to K with `[0x08000000, 0, 0, 0x08000000, 0, 0]` as six 32-bit words. Both nonzero words are the Q27 unity value. The exact copy and fill loops are `0x0c0aeed4..0x0c0aeef6` and `0x0c0aeefc..0x0c0aef1e`. The output always stores K at +6 and the original source word at +0 (`0x0c0aef20..0x0c0aef26`). It copies the source halfword at +4 unchanged when N is nonzero; when N is zero, it writes **1** to +4 and creates only identity sections (`0x0c0aef2c..0x0c0aef34`).

The resulting **counts of added identity sections**, when preparing the initialized records without changing their source counts, are:

| Stock bank rows | Bit 1 (K=5) | Bit 2 (K=8) | Bit 4 (K=8) | Bit 8 (K=5) |
| --- | ---: | ---: | ---: | ---: |
| 0 | 4 | 0 | 2 | 0 |
| 1 | 3 | 0 | 0 | 0 |
| 2–7 | 4 | 0 | 0 | 0 |
| 8 | 4 | 0 | 1 | 0 |

No stock count exceeds its capacity in these four groups. The clamp nevertheless exists in the software builder and is independent of which mode index selected the source.

## Checked file spans

These nine spans add **56 typed bytes**. They are directly read pointers; the source bank bytes and the mode table are not counted again.

| Unpacked range | Confirmed use |
| --- | --- |
| `[0x097254, 0x097258)` | Bit-8 builder source, first caller. |
| `[0x0975b0, 0x0975b4)` | Bit-1 builder source. |
| `[0x097934, 0x097938)` | Bit-4 builder source, first caller. |
| `[0x097c58, 0x097c5c)` | Bit-4 builder source, second caller. |
| `[0x097f80, 0x097f84)` | Bit-2 builder source. |
| `[0x0982e8, 0x0982ec)` | Bit-8 builder source, second caller. |
| `[0x098e44, 0x098e48)` | Pending bank base shared by the staging and local copy branches. |
| `[0x098e58, 0x098e64)` | Working bit-1 pointer, pending bit-4 pointer and working bit-4 pointer. |
| `[0x098e68, 0x098e78)` | Pending/working pointer pairs for bits 2 and 8. |

Run `python3 -B analysis/verify_xip_anc_iir_bank_preparation.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_anc_iir_bank_preparation.py) verifies the pinned image and checks the counts and local array transformations without running firmware.
