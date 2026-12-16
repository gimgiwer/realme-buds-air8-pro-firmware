# ANC capture on the main MCU: what is copied for user 2

English | [Русский](xip-anc-local-capture-setup.ru.md) · [Capture storage](init-peripherals.md) · [Sensor callbacks](sensor-callbacks.md) · [Result consumer](sensor-results.md) · [ANC coefficient banks](xip-audio-tail.md)

Stock 1.1.0.90 separates an **84-byte setup record**, a **112-byte local slot** and a **5,076-byte stored ANC configuration**. The first is copied into the second. It contains a pointer to a descriptor, not the contents of the 5,076-byte block. A different 2,720-byte copy later in the same routine concerns an IIR coefficient bank.

See also: [MCPP audio setup: five application mutex slots](xip-mcpp-audio-synchronization.md).

## Two inputs to the descriptor

The getter at `0x0c0f89f8` returns the fixed nonzero address `0x200f6d30`. The conversion at `0x0c0f7784` reads signed 32-bit words **0, 1 and 3**, not three consecutive words. It converts each to binary32 and stores the three results at `0x200f2310`. The other branch would write three copies of 512, but this getter does not return a null pointer. These are local values of unknown units.

At `0x0c0f77e2` and `0x0c0f77e4`, the caller constructs the pair at `0x200f6ca0`: the converted triple's address first, then the [stored configuration](init-peripherals.md) at `0x200ca89c`. Neither the 12-byte triple nor that configuration is inlined in the setup record.

## Exact caller layout

The code at `0x0c0f77ea` clears 84 bytes starting at the current stack pointer plus 12. It writes the following values before calling `0x0c110490` at `0x0c0f782a` with user index 2.

| Byte range in the setup record | Initial value at the call |
| --- | --- |
| 0–3 | Zero |
| 4–11 | Two 32-bit words: 32000 and 4 |
| 12–15 | Zero |
| 16–27 | Three 32-bit words: 240, 5 and 720 |
| 28–35 | Two zeros. The second comes from the three-argument flag helper at `0x0c110634` with three zero inputs. |
| 36–39 | Descriptor pointer `0x200f6ca0` |
| 40–41 | Bytes 1 and 3 |
| 42–83 | Zero |

The count 240 at 32 kHz represents **7.5 ms** of input. The [sensor-side loop](sensor-callbacks.md) separately supports five input lanes. The word 720 alone does not establish a buffer duration, a count of physical microphones or a measured delay.

## Local copy and result handler

On an ordinary first open, the code computes `0x20103a20 + 112 × 2 = 0x20103b00`, clears the slot, writes user 2 at slot byte 88 and copies the setup to bytes 4–87. It reads slot bytes 44, 84, 45, 85 in that order. This yields **1, 0, 3, 0** at `0x0c110516`. The first pair selects an enabled direction and a disabled direction. These fields are local setup evidence, not a trace of data arriving.

The call at `0x0c0f7832` goes to `0x0c11092c`. It locates the same slot and writes Thumb pointer `0x0c0f729d` at slot offset 100, i.e. `0x20103b64`. This is the [result callback](sensor-results.md), not one of the setup words. The still later copy at `0x0c0f7882` uses the first pointer at `0x200ce300` and destination `0x200f6200`. Its initial source is the [first coefficient bank](xip-audio-tail.md) at unpacked offset `0x2352c4`; the pointer can be read again at runtime.

## Checked file spans

The directly referenced words occupy **68 bytes** at `[0x0df89c,0x0df8bc)`, `[0x0e09fc,0x0e0a00)`, `[0x0f861c,0x0f8634)` and `[0x0f8958,0x0f8960)`. This does not reclassify the stored configuration or any coefficient data.

**Reproduce:** `python3 -B analysis/verify_xip_anc_local_capture_setup.py unpacked.bin`. The checker reconstructs the local record on the host. It does not execute the firmware or test a device.
