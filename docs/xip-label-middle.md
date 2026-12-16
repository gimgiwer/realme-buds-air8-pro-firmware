# Main XIP: voice timeouts and audio/sensor labels

English | [Русский](xip-label-middle.ru.md) · [Byte evidence](byte-evidence.md) · [Voice audio](voice-audio.md) · [Thread map](rtos-threads.md)

This pass types **145 bytes and seven strings** in the unpacked **1.1.0.90** image. Every string is either loaded by code or carried by a checked thread/timer descriptor. File offsets below are half-open and include the final NUL and confirmed alignment *between* strings, but not trailing alignment.

| Unpacked file range | Bytes | Referenced data |
| --- | ---: | --- |
| `0x1a296c..0x1a298c` | 32 | CP slot-0 vector-multiply singleton-input diagnostic. |
| `0x1a2994..0x1a29a5` | 17 | `capsensor_thread`, named in the thread descriptor at `0x207444`. |
| `0x1a3fac..0x1a400c` | 96 | In storage order: `ai_thread`, `APP_AI_VOICE_MIC_TIMEOUT`, `ai_voice`, `APP_AI_REV_QUEUE_RESET_TIMEOUT`, `voice_share`. |

See also: [Earlier Main XIP audio labels](xip-label-earlier.md).

## Two distinct timers

- **Named microphone timeout.** The timer descriptor at file `0x208c70` names `APP_AI_VOICE_MIC_TIMEOUT`; its Thumb entry is `0x0c1369e1`. The timer is created via `0x0c136b46` and the handle is saved at `0x2010a930`. In the `ai_thread` type-2 branch, the old timer is stopped at `0x0c136a9c` and restarted at `0x0c136aa8` with argument **15,000** when the selected record's byte +`0x32` equals 1 or byte +7 is nonzero. Expiry checks that the current selection is 0 or 1, then at `0x0c136a14` passes internal event `0x17` to `0x0c136794`. The dispatcher can call a matching handler indirectly. The timer callback itself does not directly stop a capture stream; the name and argument do not prove that the microphone always shuts off after that interval.
- **Named queue-reset timeout.** The descriptor at file `0x208da4` instead names `APP_AI_REV_QUEUE_RESET_TIMEOUT` and carries Thumb entry `0x0c1385e9`. Its callback zeros the 4,096-byte backing buffer at `0x2010f598` and tails to `0x0c1b6320` with descriptor `0x20110598`, using the same address/size pairing as initialization at `0x0c138624..0x0c138632`. That descriptor is not the capture PCM ring at `0x2010f170`. Neither the timer name nor the existence of the reset callback shows whether or when the timer expires on a device.

The four thread labels are consumed by the descriptors passed at `0x0c10b8f0` (capsensor), `0x0c136b36` (AI control), `0x0c1378ce` (AI voice) and `0x0c1390ca` (voice share). The common wrapper at `0x0c1acc3c` separates the entry pointer from the attributes. These name strings are not additional task entry points, nor a count of running threads.

## One diagnostic loaded by the coprocessor

The halfword read at CP VA `0x002096c6` is compared to 1. Its equality path loads the format `op_vmul_run: input 0 size = 1!` via the literal at file `0x02680c` and at `0x002096d4` calls `0x002b2a70`. Both checked exit sequences set return value 0. The label is stored in the main image but is referenced by CP slot 0; it is not an MCU function entry or proof of a fault. See the [CP slot-0 tail report](cp0-tail.md) for the corresponding literal island.

Run `python3 -B analysis/verify_xip_label_middle.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_label_middle.py) verifies the image digest, precise string boundaries, descriptor consumers, timeout branch/arguments, and the CP-to-flash reference. It does not execute the image or observe live audio.
