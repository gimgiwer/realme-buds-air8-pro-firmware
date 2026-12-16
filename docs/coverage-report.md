# Unpacked firmware coverage by region

English | [Русский](coverage-report.ru.md) · [Byte evidence](byte-evidence.md) · [Firmware map](firmware-map.md)

Generated for stock 1.1.0.90. Rows are ordered by unclassified bytes, then by file offset. A Thumb candidate is not a verified function. For an opaque span, its bounds are known but its internal layout is not.

Regenerate: `python3 -B analysis/coverage_report.py unpacked.bin --lang en`.

The last main region starts with the NUL-terminated ASCII build record at `0x2444c8..0x244630`. The tail after that terminator is not classified by recognizing the build text.

| Physical region | File range | Documented data | Bounded opaque | Thumb candidate | Conflict | Unclassified | Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Main XIP before sensor | `0x05bc6c..0x1c8e10` | 93032 | 0 | 509308 | 0 | 893120 | 1495460 |
| Main RAM2 | `0x00b5a8..0x019b88` | 5020 | 0 | 16358 | 0 | 37470 | 58848 |
| Main XIP after sensor | `0x1fbf74..0x23e104` | 230310 | 11088 | 0 | 0 | 29338 | 270736 |
| Main RAM1 | `0x0020b0..0x00b5a8` | 1453 | 308 | 11776 | 0 | 24599 | 38136 |
| Sensor segment 0 | `0x1c8ea0..0x1e0c80` | 1049 | 0 | 77586 | 0 | 19125 | 97760 |
| Sensor segment 2 | `0x1e0ca0..0x1e780c` | 15922 | 0 | 0 | 0 | 11578 | 27500 |
| Main initialized data | `0x23e104..0x2444c8` | 8800 | 6276 | 0 | 0 | 10464 | 25540 |
| CP data 6 | `0x050f24..0x05a4c8` | 29693 | 0 | 0 | 0 | 8615 | 38308 |
| Main upper RAM | `0x019b88..0x01d0c8` | 180 | 0 | 10522 | 0 | 2930 | 13632 |
| Sensor segment 4 | `0x1e780c..0x1fa36c` | 1198 | 0 | 73054 | 0 | 2388 | 76640 |
| CP data 8 | `0x05a4cc..0x05bc60` | 3924 | 0 | 0 | 0 | 2112 | 6036 |
| Sensor segment 5 | `0x1fa36c..0x1fbef8` | 5325 | 0 | 0 | 0 | 1727 | 7052 |
| CP resident | `0x01d0c8..0x01dc40` | 40 | 0 | 1204 | 0 | 1692 | 2936 |
| CP text 0 | `0x01dca8..0x02b3b8` | 1026 | 0 | 52474 | 0 | 1556 | 55056 |
| CP text 6 | `0x02d13c..0x039884` | 224 | 0 | 49374 | 0 | 1418 | 51016 |
| Early main XIP | `0x000010..0x0020b0` | 0 | 0 | 7242 | 0 | 1110 | 8352 |
| CP text 8 | `0x039888..0x042168` | 280 | 0 | 33970 | 0 | 790 | 35040 |
| CP data 4 | `0x050c78..0x050f20` | 327 | 0 | 0 | 0 | 353 | 680 |
| CP data 1 | `0x0509f8..0x050c70` | 284 | 0 | 0 | 0 | 348 | 632 |
| CP text 4 | `0x02c098..0x02d138` | 36 | 0 | 3912 | 0 | 308 | 4256 |
| CP data 0 | `0x042180..0x0509f8` | 3156 | 56064 | 0 | 0 | 292 | 59512 |
| CP text 1 | `0x02b3b8..0x02c090` | 28 | 0 | 3048 | 0 | 212 | 3288 |
| CP initialized data | `0x01dc40..0x01dca8` | 0 | 0 | 0 | 0 | 104 | 104 |
| Main build and tail | `0x2444c8..0x24465c` | 360 | 0 | 0 | 0 | 44 | 404 |
| Sensor header and directory | `0x1c8e10..0x1c8ea0` | 102 | 0 | 0 | 0 | 42 | 144 |
| Sensor segment 1 | `0x1e0c80..0x1e0ca0` | 0 | 0 | 0 | 0 | 32 | 32 |
| Main header | `0x000000..0x000010` | 0 | 0 | 0 | 0 | 16 | 16 |
| Sensor tail | `0x1fbf70..0x1fbf74` | 0 | 0 | 0 | 0 | 4 | 4 |
| Sensor segment 3 | `0x1fbef8..0x1fbf70` | 119 | 0 | 0 | 0 | 1 | 120 |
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
| Total |  | 401956 | 73736 | 849828 | 0 | 1051788 | 2377308 |

## Largest individual unclassified ranges

| Physical region | File range | Bytes |
| --- | --- | ---: |
| Main XIP before sensor | `0x1c1b80..0x1c8e10` | 29328 |
| Main XIP before sensor | `0x0d5ca8..0x0d9ee8` | 16960 |
| Main XIP before sensor | `0x0cf334..0x0d2b8c` | 14424 |
| Main XIP before sensor | `0x156d4c..0x15a528` | 14300 |
| Main XIP before sensor | `0x0ff98e..0x102fd0` | 13890 |
| Main XIP before sensor | `0x142422..0x1459cc` | 13738 |
| Main XIP before sensor | `0x17560e..0x177fe0` | 10706 |
| Main XIP before sensor | `0x10eb24..0x111148` | 9764 |
| Main XIP before sensor | `0x11ae4a..0x11ce14` | 8138 |
| Main XIP before sensor | `0x184080..0x186040` | 8128 |
| Main XIP before sensor | `0x198f02..0x19ad56` | 7764 |
| Main XIP before sensor | `0x0ba796..0x0bc560` | 7626 |
