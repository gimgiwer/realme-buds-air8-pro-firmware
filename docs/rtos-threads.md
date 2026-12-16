# Main MCU: RTX thread creation

English | [Русский](rtos-threads.ru.md) · [Firmware map](firmware-map.md) · [Firmware analysis](firmware-analysis.md)

Firmware `1.1.0.90` contains **26 named thread-creation call sites** in the main MCU image. The primary evidence is the code passing the thread entry and attributes, not just a set of names. The 21 calls through a compatibility wrapper include 20 flash entry points and one SRAM entry point. Five more sites use other paths. The sensor hub is outside this count.

The 26 stack ranges are 8-byte aligned, pairwise disjoint and total **112,320 bytes** (`0x1b6c0`). This sum describes configured ranges, not high-water marks or simultaneous use. A branch may never be taken, creation may fail, and indirect calls need not appear in this inventory.

See also: [Main RAM2 code and tables](ram2-map.md).

See also: [RTX timer callbacks: deadlines, queue slots and execution](rtx-timer-callback-queue.md).

See also: [RTX: 21 thread records and their stack reservations](rtx-thread-descriptor-index.md).

## How to read the evidence

All **file** columns and instruction offsets refer to the **unpacked** image. A virtual address (VA) instead refers to an address in the MCU's memory map. Thumb pointers retain bit 0; clear it before mapping to the first instruction. For XIP, subtract `0x0c018000` from the cleared pointer. For relocated code, use the relevant copy segment and its instruction alias, not the XIP formula.

The wrapper at file `0x194c3c` (VA `0x0c1acc3c`) splits a 40-byte record into an entry pointer and a 36-byte [CMSIS thread attribute block](https://github.com/ARM-software/CMSIS_5/blob/5.6.0/CMSIS/RTOS2/Include/cmsis_os2.h#L235-L246). The caller supplies the argument in `r1`. The table lists the attribute address, **four bytes after** the record start.

```asm
0x194c3c  mov   r2, r0
0x194c3e  cbz   r0, 0x0c1acc48
0x194c40  ldr   r0, [r2], #4
0x194c44  b.w   0x0c1aee1c
0x194c48  bx    lr
```

The `osThreadNew`-like target checks `IPSR`, `PRIMASK` and `BASEPRI`. On the service path, file `0x196e40` loads `r12` from `0x196e50` (value `0x0c1ae9f1`) and `0x196e44` executes `svc #0`. The corresponding service saves `r2` in `r5` and reads the stack address, size and priority from attribute offsets `+0x10`, `+0x14` and `+0x18` at file `0x196a1e..0x196a25`. The names used for these routines are inferred by comparison with [Arm RTX 5.5.1](https://github.com/ARM-software/CMSIS_5/blob/5.6.0/CMSIS/RTOS2/RTX/Source/rtx_thread.c#L1499-L1537), not recovered debug symbols.

## Calls through the wrapper

For example, the `ldr r0` at `0x0f38ee` uses literal `0x0f38fc` to obtain `0x2c21f444`; the next `bl` goes to the wrapper. The first word there is `0x0c10b725`, so `capsensor_thread` begins at instruction VA `0x0c10b724`. The next word is the name pointer. For `hci_rx_thread`, the load at `0x13bab2` uses literal `0x13baf8` to obtain `0x2c221fe0`. Its entry falls in upper SRAM: `0x019b88 + (0x0035eec8 - 0x0035c000) = 0x01ca50`. A filter that accepts only flash code pointers misses it.

| Name | BL (file) | Attr VA | Thumb pointer | Entry (file) | Stack VA | Bytes | Priority |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `qc_thread` | `0x0678ae` | `0x2c1d838c` | `0x0c07f799` | `0x067798` | `0x200d2288` | `0xc00` | 24 |
| `core_bridge_rx_thread` | `0x0dceca` | `0x2c21d744` | `0x0c0f45f9` | `0x0dc5f8` | `0x200e19f8` | `0x1200` | 40 |
| `core_bridge_tx_thread` | `0x0dced4` | `0x2c21d76c` | `0x0c0f4785` | `0x0dc784` | `0x200e2bf8` | `0xa00` | 40 |
| `app_anc_assist` | `0x0de112` | `0x2c21d858` | `0x0c0f5e51` | `0x0dde50` | `0x200e7310` | `0x800` | 40 |
| `app_anc` | `0x0e0c1e` | `0x2c21da54` | `0x0c0f8739` | `0x0e0738` | `0x200f6d50` | `0x800` | 24 |
| `BT_SYNC` | `0x0e2b72` | `0x2c21dd70` | `0x0c0faf05` | `0x0e2f04` | `0x200f7858` | `0x800` | 48 |
| `app_thread` | `0x0e72a8` | `0x2c21e00c` | `0x0c0ff1dd` | `0x0e71dc` | `0x200f8690` | `0xc00` | 40 |
| `app_audio_thread` | `0x0e9044` | `0x2c21e524` | `0x0c100f75` | `0x0e8f74` | `0x200ff620` | `0xc00` | 40 |
| `capsensor_thread` | `0x0f38f0` | `0x2c21f448` | `0x0c10b725` | `0x0f3724` | `0x20102108` | `0x800` | 40 |
| `tws_ctrl` | `0x1189e6` | `0x2c220880` | `0x0c130c7d` | `0x118c7c` | `0x20106af8` | `0xfc0` | 40 |
| `gfps_thread` | `0x11dd7e` | `0x2c220a84` | `0x0c135c71` | `0x11dc70` | `0x20109350` | `0x1000` | 24 |
| `ai_thread` | `0x11eb36` | `0x2c220c4c` | `0x0c136a29` | `0x11ea28` | `0x2010a938` | `0x1000` | 32 |
| `ai_voice` | `0x11f8ce` | `0x2c220d48` | `0x0c1382e9` | `0x1202e8` | `0x2010b968` | `0x3800` | 32 |
| `voice_share` | `0x1210ca` | `0x2c220e20` | `0x0c139429` | `0x121428` | `0x201109e0` | `0xc00` | 32 |
| `ota_rx` | `0x121b88` | `0x2c220f6c` | `0x0c139ad5` | `0x121ad4` | `0x20113878` | `0x1000` | 32 |
| `communication_server` | `0x1276d8` | `0x2c221288` | `0x0c13f425` | `0x127424` | `0x2011b818` | `0xa00` | 24 |
| `bes_bt_main` | `0x13a762` | `0x2c221f58` | `0x0c1524f1` | `0x13a4f0` | `0x2011e7a0` | `0x2200` | 40 |
| `hci_rx_thread` | `0x13baba` | `0x2c221fe4` | `0x0035eec9` | `0x01ca50` | `0x2012b660` | `0x800` | 40 |
| `audio_flinger` | `0x18ca30` | `0x2c223a68` | `0x0c1a5ae5` | `0x18dae4` | `0x20139570` | `0x2800` | 48 |
| `audio_flinger_cap` | `0x18ca54` | `0x2c223a40` | `0x0c1a5b25` | `0x18db24` | `0x20136d70` | `0x2800` | 40 |
| `app_prompt_handler` | `0x194116` | `0x2c24c978` | `0x0c1ac1c1` | `0x1941c0` | `0x2013c5c0` | `0x600` | 40 |

## Other creation paths

| Name | BL (file) | Attr VA | Thumb pointer | Entry (file) | Stack VA | Bytes | Priority |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `bt_service_thread` | `0x11a1a0` | `0x20107b04` | `0x0c132109` | `0x11a108` | `0x20107b58` | `0xc00` | 24 |
| `main` | `0x197244` | `0x200ce280` | `0x0c094921` | `0x07c920` | `0x20159f00` | `0x1900` | 24 |
| `norflash_api_thread` | `0x013718` | `0x200c7080` | `0x002c1339` | `0x012dc0` | `0x20134918` | `0x1000` | 8 |
| `idle` | `0x196de6` | `0x2c24ca94` | `0x0c1ac5dd` | `0x1945dc` | `0x2014af58` | `0x400` | 1 |
| `timer` | `0x196dfc` | `0x2c24cad0` | `0x0c1ad27d` | `0x19527c` | `0x20149f58` | `0x1000` | 40 |

- **Bluetooth service.** At `0x11a174..0x11a1a4`, `r4` points to `0x20107ad8`. With the handle at `+0x50` clear, code builds attributes at `r4+0x2c`, uses the name at `0x2c1c31e4`, sets the stack to `r4+0x80` and calls the API directly. No complete descriptor exists at that address in the file.
- **Main.** The initialized data at `0x244204` has zero stack fields. The call at `0x19723a` runs the helper at `0x1971f4` before the API call. It aligns `0x20159f07` down to `0x20159f00` and subtracts it from `0x2015b800`. The resulting `0x1900` bytes belong to the initial thread stack, not the whole `0x2100`-byte reset stack span.
- **NOR flash.** A call from SRAM at instruction VA `0x002c1c90` goes to the short forwarding stub at `0x002c4810` (file `0x016298`). Its literal at `0x0162a4` is `0x0c1aee1d`, the same API with the Thumb bit set. The attributes are copied from file `0x018b08`.
- **Kernel startup.** Both calls at `0x196de6` and `0x196dfc` go directly to the service at `0x0c1ae9f0`. The literal at `0x196e0c` selects the [RTX configuration](https://github.com/ARM-software/CMSIS_5/blob/5.6.0/CMSIS/RTOS2/RTX/Include/rtx_os.h#L424-L464) at VA `0x2c24ca14` (file `0x234a14`). It contains a tick frequency of 1,000 Hz at `+0x04`, default thread stack size `0x1000` at `+0x54`, and the idle/timer attribute pointers at `+0x58/+0x5c`. The timer path tests the queue capacity at `+0x64`: **16 messages**, not a count of software timers. The previously proposed `0x2c25c158` is part of the initialized data image; its word at `+8` points to the `RTX V5.5.1` string at `0x2c1c5514`.

[Follow the application key event queue and callback table](key-dispatch.md).

## Reproduce

```sh
python3 analysis/verify_rtos_threads.py unpacked.bin
```

The [verifier](../analysis/verify_rtos_threads.py) uses the Python standard library and the adjacent section map. It checks the image digest, scans main XIP and SRAM instruction views for direct Thumb `BL` and `B.W` encodings to the four identified targets, checks the relevant loads and selected instruction sequences, and prints tab-separated rows. Scanning halfwords is not a full control-flow reconstruction. The firmware is never executed.
