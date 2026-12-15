# Main XIP: diagnostic label banks and indicator names

English | [Русский](xip-tables.ru.md) · [Byte evidence](byte-evidence.md) · [Firmware map](firmware-map.md)

The assigned gap `[0x19e64a,0x1ad7e0)` of the unpacked **1.1.0.90** image mixes short string groups with other data. This pass grounds **3,404 bytes** using actual reads: seven indexed label banks, two direct string lookup groups, and three shared fallback values. A diagnostic label is not a callback pointer, an advertised capability, or evidence that a feature ran.

See also: [Main XIP dispatch evidence](xip-mixed.md).

See also: [Additional XIP audio records](xip-label-neighbors.md).

## Indexed labels

Ranges are half-open **unpacked file offsets**, including the last NUL and zero padding *between* strings, but excluding any trailing alignment. Every start came from a referenced pointer. The verifier checks each start, the final NUL, and that each next start aligns to four bytes after the preceding string.

| Consumer | Reader / index check (XIP VA) | Label pointer array (file) | Referenced string group (file) | Array slots / strings inside group |
| --- | --- | --- | --- | ---: |
| IIR EQ type diagnostic | `0x0c105dd4`, index ≤ 6 | `0x206b58..0x206b74` | `0x1a1bc0..0x1a1c49` | 7 / 7 |
| AI spec name | `0x0c13ea48`, index ≤ 7 | `0x209170..0x209190` | `0x1a4038..0x1a40c1` | 8 / 8 |
| Prompt ID label | `0x0c143130`, ID ≤ 44 | `0x2092f8..0x2093ac` | `0x1a4160..0x1a43f8` | 45 / 43 |
| L2CAP state label | `0x0c16126c`, state byte ≤ 9 | `0x20ac38..0x20ac60` | `0x1a4c38..0x1a4d11` | 10 / 10 |
| AVRCP event label | `0x0c1662a0`, low byte of (event − 1) ≤ 40 | `0x20ac64..0x20ad08` | `0x1a4d14..0x1a4e92` | 41 / 24 |
| AVDTP event label | `0x0c171320`, index ≤ 4 | `0x20ae20..0x20ae34` | `0x1a4eb4..0x1a4f17` | 5 / 5 |
| HFP event label | `0x0c173b60`, low byte of (event − 1) ≤ 62 | `0x20b01c..0x20b118` | `0x1a4f80..0x1a5518` | 63 / 63 |

- **EQ and AI.** The EQ label returned at `0x0c106540` is printed with band, rate, gain, center frequency and Q. The label starts at `ELE_IIR_EQ_PEAK` for index 0 and ends at `ELE_IIR_EQ_NOTCH` for 6. This is the text lookup, separate from [coefficient generation](eq-coefficients.md). Two calls in `0x0c136622..0x0c136628` query the old and requested AI spec values. The name lookup's fallback is `[INVALID]`; the eight strings do not measure the enabled assistant set.
- **Prompts.** The playback setup calls the label reader at `0x0c1abc52`. Slots 39 and 44, and IDs outside the checked range, select the same `[UNKNOWN]` string at `0x1abc64..0x1abc6e`. Other slots select names in the prompt group, but the [resource switch and queue](prompt-queue.md) are separate from this 45-slot text array.
- **Bluetooth diagnostics.** The AVRCP callback calls the event name lookup at `0x0c14ad1e`. Event values 7 and 15–30 select a shared NUL byte at `0x1a6328..0x1a6329`, also used on the fallback branch. In the AVDTP callback, `0x0c171362` fetches a pointer and `0x0c171368` stores it among log arguments, before the separate event switch. The HFP callback calls its lookup at `0x0c16aca6` and passes the result to the logger. L2CAP stores the state label alongside the PSM label from a different lookup. Out-of-range L2CAP state, AVDTP name and HFP name branches reference the shared `[]` string at `0x1ac524..0x1ac527`. For example, HFP event 53 reads `[HF_IN_BAND_RING_IND]`; the label alone does not establish that in-band ring audio plays.

## Direct lookups

- **L2CAP PSM label switch:** `0x0c15d9cc` chooses between literal pointers in the 16-word span `0x145a78..0x145ab8`. All 16 point into `0x1ac420..0x1ac522`. For example, PSM `0x19` selects `[PSM_AVDTP]`; the return at `0x0c161282`'s call site is saved as a log argument. Neither the PSM text nor the set of names inventories registered services.
- **HFP indicator matching:** Seven literals in `0x15ceec..0x15cf08` point into `0x1ac730..0x1ac770` and are passed to an exact C-string compare via `0x0c1b5b60`. These names are inputs to lookup, **not just log labels**: `service`, `call`, `callsetup`, `callheld`, `signal`, `roam`, `battchg`. Example outputs are callback words stored at context offsets +`0x38` for `service`, +`0x5c` for `call` and +`0x80` for `battchg`. Logical indicator slots do not prove an external device sends every indicator.

The pointer-word ranges above are outside the assigned string interval and can be registered separately. They do not consume bytes counted in the 3,404.

Run `python3 -B analysis/verify_xip_tables.py unpacked.bin`. The [read-only checker](../analysis/verify_xip_tables.py) verifies the image hash, each pointer span, the character and padding boundaries, the observed consumers, and the fallback relationships. It does not execute the firmware or inspect a live connection.
