# Main RAM2 and XIP: audio ring position from a paired snapshot

[Русский](ram2-audio-ring-position.ru.md) · [RAM2 audio progress helpers](ram2-utilities.md#audio-progress-and-timebase)

The linked audio helper reconstructs a byte address from a RAM2 snapshot. It places the position in the captured quarter of the ring or in the preceding quarter. The raw pointer and reconstructed position can differ. This is the ordinary in-buffer calculation in stock 1.1.0.90, not a measured stream position.

## Audio caller and snapshot

The audio-stream lookup at `0x0c1a5754` uses role records from `0x201366d8`. It selects 320 bytes per stream slot and 160 bytes per role. At `0x0c1a5774..0x0c1a5786` it checks the role's state byte for 7 and its channel byte at +0x7c against `0xff`. The branch for role 0 and a nonzero third argument calls the position helper at `0x0c1a5796`. The stream worker linked at `0x0c1a5874` passes zero in that argument, so that visible call does not establish use of the reconstructed position on a running stream.

The position helper at `0x0c1a438c` passes channel byte +0x7c and two word outputs through the veneer `0x0c1b5430` to RAM2 entry `0x002c367c`. With the priority mask saved and restored, RAM2 reads status/address twice in order at `0x002c36a4..0x002c36b4`: status at channel-relative +0x10c and address at +0x100. It compares the low 12 bits of the two status reads at `0x002c36b8..0x002c36ca`. Equal counts select the first count and first address; unequal counts select the second pair. It does not choose on address equality or retry. This is an elaboration of the previously mapped RAM2 snapshot, not an additional callback.

## Reconstruction in four quarters

Role +0x10 holds the base and +0x14 the length. Role byte +0x80 selects the count multiplier: selector 1 shifts by one, selector 2 by two, and the other observed branch keeps the count unscaled. The branches are at `0x0c1a439e..0x0c1a43a8` and `0x0c1a43ec..0x0c1a43fa`. For an ordinary buffer split into four equal quarters, the captured address must be within that buffer and the scaled count must not exceed the quarter extent.

At `0x0c1a43c4..0x0c1a43de`, the quotient and remainder of the captured byte offset give the quarter and displacement. The replacement displacement is the quarter extent **minus** the scaled count. If this displacement is strictly greater than the captured displacement, the calculation uses the previous quarter instead, wrapping quarter 0 to 3 through `0x0c1a43fc`. Equality keeps the captured quarter.

```c
count0 = status0 & 0x0fff;
count1 = status1 & 0x0fff;
count = count1;
address = (count0 == count1) ? address0 : address1;

Q = length / 4;
R = count * ((selector == 1) ? 2 : (selector == 2) ? 4 : 1);
within = (address - base) % Q;
quarter = (address - base) / Q;
remaining = Q - R;
if (remaining > within)
    quarter = (quarter + 3) % 4;
return base + quarter*Q + remaining;
```

Synthetic example: base 1000, length 256, count 16 and selector 1 give a replacement displacement of 32 bytes. Captured address 1074 is in quarter 1 at displacement 10, so the reconstructed address is 1032 in quarter 0. Captured address 1096 is in quarter 1 at displacement 32 and stays 1096. Captured address 1010 wraps to the previous quarter and returns 1224. These examples check the formula without relying on a device or live DMA transfer.

## Checked file spans

Four words occupy `[0x18d7d4,0x18d7e4)`. Load `0x0c1a5766` takes the role-table base `0x201366d8`. Loads `0x0c1a57c2` and `0x0c1a57ce` share diagnostic name pointer `0x2c1b8d5c`; `0x0c1a57c4` and `0x0c1a57cc` read message pointers `0x2c1c4f44` and `0x2c1c4f54`. Terminal calls at `0x0c1a57c6` and `0x0c1a57d0` take the previously established `0x0c1b60c0 → 0x002b4a48` path, so the following words are marked as data. With the veneer pointer below this adds 20 new typed bytes.

The four-byte pointer at `[0x19d43c,0x19d440)` is `0x002c367d`, loaded at `0x0c1b5432` and branched to at `0x0c1b5438`. The RAM2 snapshot literals at `0x015168` were already mapped. Run `python3 -B analysis/verify_ram2_audio_ring_position.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_ram2_audio_ring_position.py) reads pinned instructions and data and evaluates synthetic examples without executing firmware.
