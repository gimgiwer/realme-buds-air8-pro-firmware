# XIP: ANC Assist frame dispatch at 16 and 32 kHz

English | [Русский](xip-assist-rate-dispatch.ru.md) · [Local input-path projection](xip-input-path-config.md) · [ANC Assist FIR processing](xip-assist-fir-processing.md)

Static evidence for stock firmware **1.1.0.90**. Code uses the Main XIP view at **0x0c018000**; the file ranges are half-open offsets in the unpacked image. This is the ordinary local frame handoff, not a finding about live rates, enabled modules or physical inputs.

See also: [ANC core startup and spectrum](xip-anc-assist-core.md).

## Slot scan and rate selection

The two dispatchers at **0x0c0f640c** (32,000) and **0x0c0f648c** (16,000) use the same local array of **32 one-word slots** at **0x200e70f4** and reload the mask at **0x200e7174** at each slot. They scan in increasing slot order. A set mask bit selects a slot for consideration, not an unconditional callback. For a populated slot, the function pointer at **+0x1c** and then the rate getter at **+0x10** must be present. The getter is called, its **integer return** is compared with exactly **0x7d00** or **0x3e80**, and only a match reaches the frame callback at **+0x1c** with the address of the assembled local descriptor. The instruction groups **0x0c0f6448..0x0c0f6478** and **0x0c0f64c4..0x0c0f64f4** show both sequences.

The 32,000 dispatcher reads the mode byte **0x200ca838** and bypasses the slot scan when it equals **3**. The 16,000 dispatcher does not have that gate and calls **0x0c0f96b8** once after its scan. Both dispatchers return **0** on ordinary return, regardless of which callbacks ran. This is not a per-module result or a count of callbacks.

```text
if rate == 32000 and local_mode == 3:
    return 0
for i in 0..31:
    if current_mask() & (1 << i):
        slot = slots[i]
        if slot and slot.frame and slot.rate and slot.rate() == rate:
            slots[i].frame(&frame)
if rate == 16000:
    followup()
return 0
```

For a synthetic fixed mask with bits **0, 2, 3, 4 and 31** set and slot rates **32,000, 16,000, 32,000, 16,000 and 32,000** respectively, the 16,000 dispatcher invokes slots **2, 4**. At a local mode other than 3, the 32,000 dispatcher invokes **0, 3, 31**. At mode 3 it invokes none. This is a branch example, not a claim about a stock mask value.

## Five logical lanes in four groups

The ordinary producer at **0x0c0f6508** constructs the same four pointer/count groups for both rate paths. The registration at **0x0c0f5c08** supplies callback **0x0c0f672d**, whose direct call at **0x0c0f673e** enters the producer. A separate local voice-capture branch at **0x0c1a7d54** calls **0x0c0f6750**, which enters the same producer at **0x0c0f675a**.

The initializer at **0x0c0f5cb0..0x0c0f5ce4** writes the five lane bases from scratch base **0x200e3890**. The producer adds the same byte cursor to each lane base and passes addresses of temporary arrays of pointers. Each count is a byte in the descriptor; the table below uses zero-based scratch-lane numbers, not microphones, channel roles or port IDs.

| Descriptor pointer / count | Initialized pointer variable(s) | Offset(s) from scratch base | Logical lanes / count |
|---|---|---|---|
| **+0x00 / +0x04** | **0x200e70dc** | **0x0000** | **0 / 1** |
| **+0x08 / +0x0c** | **0x200e70d8** | **0x0b40** | **1 / 1** |
| **+0x10 / +0x14** | **0x200e70f0** | **0x1680** | **2 / 1** |
| **+0x18 / +0x1c** | **0x200e70e4**, **0x200e70e8** | **0x21c0**, **0x2d00** | **3, 4 / 2** |

The 16,000 path passes **120** at **+0x24** and advances its cursor by **0x1e0** (480) bytes per frame at **0x0c0f6636** before calling the dispatcher at **0x0c0f663c**. The separate pre-decimation path supplies **240** at the same field and advances by **0x3c0** (960) bytes per frame at **0x0c0f66ca** after calling the 32,000 dispatcher at **0x0c0f66be**. These are counts of **four-byte transfer words per lane**, not codec bit depth. On completion of that pre-decimation loop, the producer rejoins the FIR call path rather than bypassing the later 16,000 frame preparation. The 16,000 producer additionally supplies a zero word at **+0x20**; the 32,000 dispatcher does not set that field in its descriptor. No meaning is assigned to it here.

## Checked file spans

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| **[0x0ddc44, 0x0ddc48)** | 4 | Registered producer-wrapper callback, loaded at **0x0c0f5bf8**. |
| **[0x0dddbc, 0x0dddc4)** | 8 | Initial scratch base and destination of the lane pair. |
| **[0x0dddf4, 0x0dde00)** | 12 | Initial destinations of the three single lanes. |
| **[0x0de480, 0x0de48c)** | 12 | Mode, slot-array and mask pointers used by the 32,000 dispatcher. |
| **[0x0de500, 0x0de508)** | 8 | Independent slot-array and mask literals for the 16,000 dispatcher. |
| **[0x0de70c, 0x0de714)** | 8 | Two single-lane pointer variables read by the producer. |
| **[0x0de724, 0x0de72c)** | 8 | First-lane and lane-pair pointer variables read by the producer. |

The checker covers these **60 bytes**, the two frame-call branches, and the scoped terminal call sites at **0x0c0f66e8** and **0x0c0f97c8** that bound the static code walk. The registration pool also follows a call without return at **0x0c0f5c2a** → **0x0c0f575c**, whose straight-line terminal call is at **0x0c0f5762**. It does not execute the firmware or establish which callback groups are active on a device.

```sh
python3 analysis/verify_xip_assist_rate_dispatch.py unpacked.bin
```
