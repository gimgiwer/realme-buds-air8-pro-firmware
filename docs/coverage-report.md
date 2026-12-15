# Unpacked firmware coverage by region

English | [Русский](coverage-report.ru.md) · [Byte evidence](byte-evidence.md) · [Firmware map](firmware-map.md)

Generated for stock 1.1.0.90. Rows are ordered by unclassified bytes, then by file offset. A Thumb candidate is not a verified function. For an opaque span, its bounds are known but its internal layout is not.

Regenerate: `python3 -B analysis/coverage_report.py unpacked.bin --lang en`.

The last main region starts with the NUL-terminated ASCII build record at `0x2444c8..0x244630`. The tail after that terminator is not classified by recognizing the build text.

| Physical region | File range | Documented data | Bounded opaque | Thumb candidate | Conflict | Unclassified | Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Main XIP before sensor | `0x05bc6c..0x1c8e10` | 80346 | 0 | 412810 | 0 | 1002304 | 1495460 |
| Main XIP after sensor | `0x1fbf74..0x23e104` | 200578 | 0 | 0 | 0 | 70158 | 270736 |
| Main RAM2 | `0x00b5a8..0x019b88` | 448 | 0 | 12408 | 0 | 45992 | 58848 |
| CP text 0 | `0x01dca8..0x02b3b8` | 8 | 0 | 23182 | 0 | 31866 | 55056 |
| Main RAM1 | `0x0020b0..0x00b5a8` | 0 | 0 | 10638 | 0 | 27498 | 38136 |
| Sensor segment 0 | `0x1c8ea0..0x1e0c80` | 224 | 0 | 70260 | 0 | 27276 | 97760 |
| Main initialized data | `0x23e104..0x2444c8` | 2914 | 6592 | 0 | 0 | 16034 | 25540 |
| Sensor segment 2 | `0x1e0ca0..0x1e780c` | 11926 | 0 | 0 | 0 | 15574 | 27500 |
| Main upper RAM | `0x019b88..0x01d0c8` | 0 | 0 | 718 | 0 | 12914 | 13632 |
| CP data 6 | `0x050f24..0x05a4c8` | 26427 | 0 | 0 | 0 | 11881 | 38308 |
| Sensor segment 4 | `0x1e780c..0x1fa36c` | 30 | 0 | 68546 | 0 | 8064 | 76640 |
| Sensor segment 5 | `0x1fa36c..0x1fbef8` | 0 | 0 | 0 | 0 | 7052 | 7052 |
| CP data 8 | `0x05a4cc..0x05bc60` | 56 | 0 | 0 | 0 | 5980 | 6036 |
| CP resident | `0x01d0c8..0x01dc40` | 0 | 0 | 628 | 0 | 2308 | 2936 |
| CP text 6 | `0x02d13c..0x039884` | 0 | 0 | 49430 | 0 | 1586 | 51016 |
| Early main XIP | `0x000010..0x0020b0` | 0 | 0 | 7186 | 0 | 1166 | 8352 |
| CP text 8 | `0x039888..0x042168` | 0 | 0 | 34006 | 0 | 1034 | 35040 |
| CP data 4 | `0x050c78..0x050f20` | 56 | 0 | 0 | 0 | 624 | 680 |
| CP data 1 | `0x0509f8..0x050c70` | 56 | 0 | 0 | 0 | 576 | 632 |
| CP text 4 | `0x02c098..0x02d138` | 0 | 0 | 3862 | 0 | 394 | 4256 |
| CP data 0 | `0x042180..0x0509f8` | 3156 | 56064 | 0 | 0 | 292 | 59512 |
| CP text 1 | `0x02b3b8..0x02c090` | 0 | 0 | 3094 | 0 | 194 | 3288 |
| Sensor segment 3 | `0x1fbef8..0x1fbf70` | 0 | 0 | 0 | 0 | 120 | 120 |
| CP initialized data | `0x01dc40..0x01dca8` | 0 | 0 | 0 | 0 | 104 | 104 |
| Sensor header and directory | `0x1c8e10..0x1c8ea0` | 72 | 0 | 0 | 0 | 72 | 144 |
| Main build and tail | `0x2444c8..0x24465c` | 360 | 0 | 0 | 0 | 44 | 404 |
| Sensor segment 1 | `0x1e0c80..0x1e0ca0` | 0 | 0 | 0 | 0 | 32 | 32 |
| Main header | `0x000000..0x000010` | 0 | 0 | 0 | 0 | 16 | 16 |
| Sensor tail | `0x1fbf70..0x1fbf74` | 0 | 0 | 0 | 0 | 4 | 4 |
| CP text 2 | `0x02c090..0x02c094` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP text 3 | `0x02c094..0x02c098` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP text 5 | `0x02d138..0x02d13c` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP text 7 | `0x039884..0x039888` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP text 9 | `0x042168..0x04216c` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP text 10 | `0x04216c..0x042170` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP text 11 | `0x042170..0x042174` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP alignment | `0x042174..0x042180` | 12 | 0 | 0 | 0 | 0 | 12 |
| CP data 2 | `0x050c70..0x050c74` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP data 3 | `0x050c74..0x050c78` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP data 5 | `0x050f20..0x050f24` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP data 7 | `0x05a4c8..0x05a4cc` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP data 9 | `0x05bc60..0x05bc64` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP data 10 | `0x05bc64..0x05bc68` | 4 | 0 | 0 | 0 | 0 | 4 |
| CP data 11 | `0x05bc68..0x05bc6c` | 4 | 0 | 0 | 0 | 0 | 4 |
| Total |  | 326725 | 62656 | 696768 | 0 | 1291159 | 2377308 |

## Largest individual unclassified ranges

| Physical region | File range | Bytes |
| --- | --- | ---: |
| Main XIP before sensor | `0x1c1b61..0x1c8e10` | 29359 |
| Main XIP after sensor | `0x234954..0x23b32c` | 27096 |
| Main XIP before sensor | `0x0cd0ee..0x0d2e54` | 23910 |
| Main XIP before sensor | `0x1a6329..0x1abc64` | 22843 |
| Main XIP before sensor | `0x0d4ce2..0x0d9f58` | 21110 |
| Main XIP before sensor | `0x0edde2..0x0f2de4` | 20482 |
| CP text 0 | `0x026806..0x02b1d8` | 18898 |
| Main XIP before sensor | `0x10d09a..0x111148` | 16558 |
| Main XIP before sensor | `0x156d4c..0x15a528` | 14300 |
| Main XIP before sensor | `0x0ff98e..0x102fd0` | 13890 |
| Main XIP before sensor | `0x142422..0x1459cc` | 13738 |
| Main XIP before sensor | `0x19e64a..0x1a1bc0` | 13686 |
