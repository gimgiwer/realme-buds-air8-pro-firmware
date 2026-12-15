# Main XIP: registered callbacks and inline branch tables

English | [Русский](xip-mixed.ru.md) · [Firmware map](firmware-map.md) · [Byte evidence index](byte-evidence.md)

This note covers verified islands in unpacked `0x17800c..0x183c7c` of firmware **1.1.0.90**. In this main-MCU XIP view, add `0x0c018000` to a physical file offset to obtain the executable-view address. File intervals are half-open. The note explains address references and internal dispatch, not which routes occurred on real earbuds. No target code was executed.

See also: [Peripheral dispatch in XIP](xip-peripheral-dispatch.md).

## Registration and service callbacks

The first word of the window, at file `0x17800c`, is an odd callback pointer `0x0c18c71d`, not Thumb instructions. The adjacent initializer at `0x0c18ffe0` loads it at `0x0c18ffe2` and `0x0c18fffc`, passing it to the same registration helper `0x0c158778`.

A separate initializer at `0x0c19bc7c`, called from `0x0c189cd0`, loads the odd value `0x0c19b789` from file `0x183cf0` at two sites, `0x0c19bcb0` and `0x0c19bcbe`. It submits that value to `0x0c158778` for two IDs, `0x1f` and `0x27`. The helper hands off `0x0c15e439` to `0x0c158610`; the routine at the former address with bit 0 cleared stores the registration ID into the record halfword at `+0x04` and the callback word at `+0x0c` (stores at `0x0c15e496` and `0x0c15e498`). This proves the callback use of the pointer, not live registration on a particular device. The word at `0x183cf0` lies outside the scoped window and is not one of its annotations.

The `SADD`-labelled allocator at `0x0c1929ac` prepends the new record to the list at owner `+0x84` (`0x0c1929ee..0x0c1929f4`). Its static pool contains three pointers, consumed by separate LDR and call sites rather than indexed as a table:

| File word | Callable address | Load → hand-off | Observed internal event into `0x0c1916f0` |
|---|---|---|---|
| `0x17ab38` | `0x0c191940` | `0x0c192a64` → `0x0c192a6c` | `0x1f00` or `0x1f01` |
| `0x17ab3c` | `0x0c191970` | `0x0c192aec` → `0x0c192af0` | `0x1f0a` |
| `0x17ab40` | `0x0c192274` | `0x0c192b0a` → `0x0c192b16` | `0x1f08` on the sending branch |

The receiving routine traverses a service list. It loads a record callback from `+0x20` before the indirect call at `0x0c19182c`. A separate list supplies callbacks from node `+0x08` before the call at `0x0c191840`. Literal references to `SVCS`, `SVCE`, `SEVT` and the list base belong to the same pool; the tags support the diagnostic names but do not by themselves identify public APIs.

## Bounded inline branch tables

| Instruction VA | Guards on the table index | File data | Entries / unique destinations |
|---|---|---|---:|
| `0x0c196aa2` TBH | index minus 3, unsigned above `0x1e` branches around the table | `0x17eaa6..0x17eae4` | 31 halfwords / 10 |
| `0x0c199f5a` TBH | index minus 2, unsigned above `0x50` branches around the table | `0x181f5e..0x182000` | 81 halfwords / 11 |
| `0x0c19b7c8` TBB | index minus `0x1e00`, unsigned above 6 branches around the table | `0x1837cc..0x1837d3` | 7 bytes / 7 |

For these PC-based branches the first data entry and target origin both use **instruction address + 4**, without aligning down to a four-byte boundary. A destination is that origin plus twice the unsigned table entry. The final TBB byte index is 6; the zero at `0x1837d3` is outside the table and remains unclassified here. The callback has an earlier special-case return for event `0x1e05`, so seven indexed destinations do not mean seven events take the table path.

The two TBH functions have local direct callers in the registered callback: `0x0c19bbbe` → `0x0c196a74` and `0x0c19b9aa` → `0x0c199ee4`. The checker verifies the guard instructions, table widths, sizes, relative targets and counts. This does not assign application meanings to the table indices.

## Byte annotations and reproducibility

| Unpacked range | Annotation ID | Data |
|---|---|---|
| `0x17800c..0x178010` | `xip-registration-literal` | One registration pointer |
| `0x179918..0x179940` | `xip-service-event-literals` | Ten consumed service-event literals |
| `0x17ab28..0x17ab38` | `xip-sadd-diagnostic-literals` | Four diagnostic literals |
| `0x17ab38..0x17ab44` | `xip-sadd-deferred-pointers` | Three deferred callback pointers |
| `0x17eaa6..0x17eae4` | `xip-event-tbh-31` | Halfword branch offsets |
| `0x181f5e..0x182000` | `xip-event-tbh-81` | Halfword branch offsets |
| `0x1837cc..0x1837d3` | `xip-service-tbb-7` | Byte branch offsets |
| `0x183b0c..0x183b3c` | `xip-service-dispatch-log-literals` | Twelve consumed diagnostic literals |
| `0x183c60..0x183c7c` | `xip-service-dispatch-tail-literals` | Seven consumed tail diagnostic literals |

These nine ranges cover **379 bytes** of data. They exclude the strings pointed to by the pools and do not classify the full surrounding window. The five independent walk seeds provided by the verified registration, direct allocator call and deferred references are `0x0c19b788`, `0x0c1929ac`, `0x0c191940`, `0x0c191970` and `0x0c192274`. Further reachable Thumb bytes remain candidates, not an exhaustive function inventory.

```sh
python3 analysis/verify_xip_mixed.py unpacked.bin
```
