# Prompt rate configuration: saved stream-info copy

English | [Русский](xip-prompt-rate-config.ru.md) · [Prompt sources and rate table](xip-prompt-source-records.md) · [Local playback configuration](xip-prompt-playback-config.md)

Stock **1.1.0.90** copies a 12-byte record already saved in the decoder context before selecting the rate for local prompt playback. The setup path uses byte 1 of that copy. Only request ID `0x2e` retains the rate derived from that byte; all other IDs reaching this block read a shared RAM word instead. This is setup evidence, not evidence that any included clip plays at the selected rate.

## Saved record and rate selection

At `0x0c1abce4..0x0c1abcea`, XIP passes the decoder context and stack +`0x18` to the veneer at `0x0c1b5c80`. Its file word `0x19dc8c` contains the Thumb pointer `0x0035e819`. The upper-RAM helper at `0x0035e818` checks both pointers, then uses one load-multiple and one store-multiple at `0x0035e828` and `0x0035e82a` to copy exactly three words from context +`0x14e8`. It returns zero on that copy path. The helper does not read frame bytes and the roles of the other eleven copied bytes are not needed to prove this rate selection.

After the copy, the XIP caller immediately reads byte 1 at `0x0c1abcee`, not the return code. For code 1, 2 or 3, the unsigned index is code minus one and selects 32,000, 44,100 or 48,000 from the existing three-word table. The other branch uses an immediate 16,000. The separate ID comparison at `0x0c1abd14` uses the request byte already loaded at `0x0c1abbf8`. If it differs from `0x2e`, that branch replaces the provisional rate by a load from `0x200ce1c8`. The file initializer is 16,000; it does not prove that the live word remains 16,000. Finally `0x0c1abd32` stores the selected value at configuration offset +4, before the local stream-open call at `0x0c1abd7c`.

For the normal copy and setup path, the following pseudocode is in operation order. A byte is treated as unsigned; `R` is the current RAM value, and `table` is the existing three-word lookup.

```text
info[0..12) = copy_bytes(context + 0x14e8, 12)
index = uint8(info[1] - 1)
selected = table[index] if index <= 2 else 16000
if request_byte != 0x2e:
    selected = R
config[+4] = selected
```

| Synthetic copied byte 1 | Selected for ID `0x2e` | Selected for ID `0x31`, with initialized R |
| ---: | ---: | ---: |
| 0 | 16,000 | 16,000 |
| 1 | 32,000 | 16,000 |
| 2 | 44,100 | 16,000 |
| 3 | 48,000 | 16,000 |

These are host-only rate-selection cases. In a separate control, code 3 and synthetic R=32,000 give 32,000 for ID `0x31`, not 48,000 and not a hardcoded 16,000. None of the cases is an asset lookup or a measurement.

<a id="checked-file-spans"></a>

## Checked file spans

| Unpacked range | Proven use |
| --- | --- |
| `[0x193eac,0x193eb4)` | Two XIP literals: table address and shared rate word address. |
| `[0x19dc8c,0x19dc90)` | Upper-RAM saved-record copy veneer target. |
| `[0x24414c,0x244150)` | Initial value of the shared rate word. |

The already documented table at `[0x20bd48,0x20bd54)` is reused, not counted as new data. The single witnessed load-alias root `0x2015e819` adds 34 Thumb-candidate bytes at `[0x01c3a0,0x01c3c2)` in Main upper RAM. Candidate coverage is a static walker result, not a rate or playback measurement.

**Reproduce:** `python3 -B analysis/verify_xip_prompt_rate_config.py unpacked.bin`. The [checker](../analysis/verify_xip_prompt_rate_config.py) pins the stock image and verifies the copy, field selection, literals and synthetic cases without executing the firmware.
