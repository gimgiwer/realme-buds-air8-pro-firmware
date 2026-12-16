# RTX: 21 thread records and the words that select them

English | [Русский](rtx-thread-descriptor-index.ru.md) · [All 26 named creation sites](rtos-threads.md) · [Timer callbacks](rtx-timer-callback-queue.md)

The 21 calls through the stock 1.1.0.90 compatibility wrapper refer to **21 separate 40-byte records**. Their configured stacks reserve **93,632 bytes** of the 112,320 bytes in the larger inventory. The other five sites do not use this record path. Stack reservations are not measured use, and the number of records is not a count of simultaneously running threads.

## Reading the record

A short PC-relative load supplies the record address in `r0`. The wrapper at `0x0c1acc3c` preserves it in `r2`, loads the first word as the entry point and advances `r2` by four. Thus the attributes passed to the thread API begin **one word after** the address loaded by the caller. The table uses offsets in the unpacked file, not live addresses.

| Offset from record | Contents |
| --- | --- |
| `+0x00`, `+0x04` | Odd Thumb entry pointer, then pointer to a NUL-terminated name |
| `+0x08`, `+0x0c`, `+0x10` | All three words are zero across all 21 records |
| `+0x14`, `+0x18`, `+0x1c` | Stack address, stack size in bytes, priority |
| `+0x20`, `+0x24` | Raw pair (1, 0) in 20 records and (2, 0) for `ota_rx`. No scheduling behavior is inferred from this difference. |

The groups by raw priority are **24**: 4 records and 11,776 bytes; **32**: 4 and 25,600; **40**: 11 and 43,968; **48**: 2 and 12,288. Priority 40 has the largest subtotal, but the largest individual reservation belongs to `ai_voice` at priority 32.

## Checked file spans

For each load site, the literal lies at `align_down(site + 4, 4) + 4 × imm8`. Subtracting the flash base from its value yields the record offset. The second word of the record points to the name. **R** marks a newly classified record (40 bytes), **L** a literal (4 bytes) and **N** the exact ASCII name including the final zero. An unmarked item was already covered; nothing is counted twice.

| Thread | Load site | L | R | N | Stack bytes | Priority | New |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `qc_thread` | `0x0678aa` | `0x0678cc` | `0x1c0388` | `0x1a0e10` | 3072 | 24 | RLN |
| `core_bridge_rx_thread` | `0x0dcec8` | `0x0dcf24` | `0x205740` | `0x1a18ac` | 4608 | 40 | N |
| `core_bridge_tx_thread` | `0x0dced2` | `0x0dcf28` | `0x205768` | `0x1a1894` | 2560 | 40 | N |
| `app_anc_assist` | `0x0de110` | `0x0de168` | `0x205854` | `0x1a18d0` | 2048 | 40 | RL |
| `app_anc` | `0x0e0c1c` | `0x0e0cac` | `0x205a50` | `0x1a18e0` | 2048 | 24 | RL |
| `BT_SYNC` | `0x0e2b70` | `0x0e2bac` | `0x205d6c` | `0x1a1928` | 2048 | 48 | RLN |
| `app_thread` | `0x0e72a6` | `0x0e72c4` | `0x206008` | `0x1a1aac` | 3072 | 40 | RL |
| `app_audio_thread` | `0x0e9042` | `0x0e9060` | `0x206520` | `0x1a1ab8` | 3072 | 40 | RL |
| `capsensor_thread` | `0x0f38ee` | `0x0f38fc` | `0x207444` | `0x1a2994` | 2048 | 40 | RL |
| `tws_ctrl` | `0x1189e4` | `0x118a1c` | `0x20887c` | `0x1a3d34` | 4032 | 40 | RLN |
| `gfps_thread` | `0x11dd7a` | `0x11ddbc` | `0x208a80` | `0x1a3e14` | 4096 | 24 | RLN |
| `ai_thread` | `0x11eb32` | `0x11eb70` | `0x208c48` | `0x1a3fac` | 4096 | 32 | RL |
| `ai_voice` | `0x11f8cc` | `0x11f900` | `0x208d44` | `0x1a3fd4` | 14336 | 32 | RL |
| `voice_share` | `0x1210c8` | `0x1210e4` | `0x208e1c` | `0x1a4000` | 3072 | 32 | RL |
| `ota_rx` | `0x121b84` | `0x121bb0` | `0x208f68` | `0x1a400c` | 4096 | 32 | RLN |
| `communication_server` | `0x1276d6` | `0x127704` | `0x209284` | `0x1a4128` | 2560 | 24 | RLN |
| `bes_bt_main` | `0x13a75e` | `0x13a798` | `0x209f54` | `0x1a4b60` | 8704 | 40 | RLN |
| `hci_rx_thread` | `0x13bab2` | `0x13baf8` | `0x209fe0` | `0x1a4b6c` | 2048 | 40 | RLN |
| `audio_flinger` | `0x18ca2e` | `0x18caac` | `0x20ba64` | `0x1a5858` | 10240 | 48 | – |
| `audio_flinger_cap` | `0x18ca52` | `0x18cab4` | `0x20ba3c` | `0x1a5844` | 10240 | 40 | – |
| `app_prompt_handler` | `0x194114` | `0x19415c` | `0x234974` | `0x1a596c` | 1536 | 40 | L |

Two setup routines show why a literal pool can look like more code. Four calls at `0x0c0f612c`, `0x0c0f6134`, `0x0c0f613e` and `0x0c0f8c96` all reach the same non-returning path via `0x0c1b60c0`. The linear walk must not fall through these calls. The actual loads in the two routines address every word in `[0x0de144,0x0de180)` and `[0x0e0c9c,0x0e0cd0)`. Of the 28 words, two are the ANC thread literals already listed above. The other 26 contain state or flash references. Their classification does not establish the meaning of every referenced object.

The net addition is **949 data bytes in 47 ranges**: 16 records (640), 17 literals (68), 10 names (137) and four remaining pieces of the two pools (104). This does not include padding or bytes reached solely by an erroneous fall-through.

**Reproduce:** `python3 -B analysis/verify_rtx_thread_descriptor_index.py unpacked.bin`. The checker also verifies the wrapper call sites, the terminal path and the disjoint stack reservations. It does not execute the image.
