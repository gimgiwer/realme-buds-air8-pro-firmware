# Main MCU: local battery sample timer cadence

English | [Русский](xip-battery-sample-cadence.ru.md) · [Battery sample window](xip-battery-sample-window.md) · [Battery reporting](battery-reporting.md) · [RTX configuration](rtos-threads.md)

Stock **1.1.0.90** can request a period of 200 or 10,000 RTX ticks on **the same** `APP_BATTERY` timer. A local byte controls when these requests are issued; it is not a readback of whether the timer is running. This timer schedules a sample request, not the gauge conversion or a low-battery sound.

See also: [Battery plug events: qualification and timer restarts](xip-battery-plug-debounce.md).

## One named periodic timer

Initialization reads the handle at `0x200f80a8` (`0x0c0fca1e..0x0c0fca24`). If it is zero, the code at `0x0c0fcad0..0x0c0fcad8` passes descriptor `0x2c21de78` and type 1 to the creator, then stores the returned handle back to the same slot. The helper at `0x0c1accd8` loads the record's callback and passes the following 16 bytes as attributes. The 20-byte record starts at file `0x205e78`: `0x0c0fc525` is the odd sample-request callback, and `0x2c1b99b4` points to the exact NUL-terminated name `APP_BATTERY`. Its three remaining attribute words are zero.

The timer creator's local service stores the requested type byte at object offset 3 (`0x0c1ad0fa`, `0x0c1ad12e`). The expiry path checks that byte for 1 at `0x0c1ad0d8..0x0c1ad0e2` and reinserts that timer using its saved period. The start service stores the caller's period at object offset 20 (`0x0c1ad23e`); the RTX timer loop decrements the current tick count at `0x0c1ad098..0x0c1ad09e`. This is a periodic timer type and a tick argument, not an instruction that sleeps the caller.

## Policy byte and two period requests

The policy byte is at `0x200f80c0` (driver block `0x200f80ac` +20). Initialization writes **3**, not 0 or 1, at `0x0c0fca56`. The two helpers make different equality tests and both update this byte **before** asking to stop and start the same timer:

| Local branch | Do nothing when | Otherwise |
|---|---|---|
| `0x0c0fc998..0x0c0fc9ba` | Policy byte already 0 | Write 0; request stop, then start with 200 ticks |
| `0x0c0fc580..0x0c0fc59a` | Policy byte already 1 | Write 1; request stop, then start with 10,000 ticks |
| `0x0c0fc9c4..0x0c0fc9d0` | No policy test here | Request stop only; do not write the policy byte |

Both scheduling branches reach the same wrappers, stop `0x0c1ad3bc` and start `0x0c1ad398`. The existing [RTX configuration](rtos-threads.md) supplies 1,000 ticks per second. Thus the two arguments correspond nominally to 0.2 and 10 seconds on that timebase; this is not a measurement of delivery delay, sample completion or the elapsed time between actual readings.

```text
if selected_helper_is_short and policy != 0:
    policy = 0
    stop(handle)
    start(handle, 200)
if selected_helper_is_long and policy != 1:
    policy = 1
    stop(handle)
    start(handle, 10000)
# The separate stop-only helper does not change policy.
```

As a synthetic sequence, start with the initialized byte 3 and visit short, short, long, long: the requested starts are 200, none, 10,000, none. A stop-only call after that leaves the byte at 1; the byte alone therefore cannot show that the long timer is running. The separately named `QC_AMING` uses handle `0x200f80a4` (`0x0c0fc8fe`) and has its own [sound routing](power-prompts.md). Its interval does not enter the sample policy above.

## Checked file spans

| Half-open file span | Direct evidence |
|---|---|
| `[0x0e460c,0x0e4610)` | Handle-slot literal read by the long branch |
| `[0x0e49bc,0x0e49c4)` | Driver-state and handle-slot literals read by the short helper |
| `[0x0e49d4,0x0e49d8)` | Handle-slot literal read by the stop-only helper |
| `[0x0e4af0,0x0e4af4)`, `[0x0e4b10,0x0e4b14)` | Handle slot and descriptor literals read by the initializer |
| `[0x1a19b4,0x1a19c0)` | Exact timer name including terminator |
| `[0x205e78,0x205e8c)` | Callback word and full 16-byte attribute block |

The [offline checker](../analysis/verify_xip_battery_sample_cadence.py) checks these 56 bytes, their readers, the timer-service witnesses and the synthetic policy sequence. It does not execute firmware or use a device.
