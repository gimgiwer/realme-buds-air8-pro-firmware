# NTC telemetry and case input (1.1.0.90)

English | [Русский](peripherals.ru.md) · [Firmware analysis](firmware-analysis.md)

Two corrections matter when interpreting logs. The NTC routine can return **255** in the temperature field, even though its table ends at +70. The case input uses **two different sampling schedules**, selected by the previous state. Neither the temperature field nor a single GPIO read describes the final device state.

These are static observations from the unpacked image (SHA-256 `c6866ea8f2d15d074c7d2247ff288d3a7bd95232c5872a858a5e6a73ab055bcd`). For the Thumb routines below, subtract `0x0c018000` from the even instruction address to get the file offset. Odd callback pointers include the Thumb bit. Function names and flag letters are descriptive.

See also: [Board power states](board-power.md).

See also: [Peripheral data in XIP](xip-peripheral-data.md).

See also: [Peripheral sample and state transitions](peripheral-sampling-state.md).

## NTC: two paths to one converter

The periodic path does more than look up an ADC reading:

1. At `0x0c07600c` and `0x0c076010`, the code requests a sample and then asks the event queue to process it. Both helpers check that the byte at `0x200ce810` is zero. The first helper (`0x0c07defc`) calls `0x0c099154` with channel 3, mode `-1` and callback `0x0c07dce9`. That callback stores the low halfword of its second argument at `0x200cef7e`. The second helper (`0x0c0812e8`) posts event `0x1f`. Registration at `0x0c0814aa` maps this event to `0x0c080111`, which calls `0x0c07de38`. The request and the post are separate: this does not prove that the queued consumer always sees a fresh sample. The reschedule path at `0x0c076032` passes 10,000 and callback `0x0c076009` to `0x0c07b6dc`.
2. The consumer rejects raw values **0 through 29**. At `0x0c07de9e` it counts these in byte `0x200cef8c`. Starting at zero, the sixth such reading clears the count, sets `0x200cef86` and branches to `0x0c076930(0)`. An accepted reading clears the flag, but this routine does **not** clear the rejection count on acceptance. The six rejects need not be consecutive.
3. For values ≥30, it stores a halfword in slot `old_count % 5` at `0x200cef90` and increments the word at `0x200cef88`. With a zero initial count the first **five** accepted samples pass through unchanged. From the sixth, it divides the sum of the five latest entries by five, dropping the remainder. The sum is narrowed to 16 bits before division (`0x0c07de86`). The result goes to `0x200cef7c`; the tail branch at `0x0c07de9a` supplies both output pointers: class at `0x200c81c2` and temperature at `0x200cef80`.
4. The other path uses a separate halfword at `0x200ceb3a`, written by callback `0x0c079c21` and read at `0x0c07a454`. The two direct calls at `0x0c07d138` and `0x0c0e586a` skip the ring and pass a null class pointer. They still run the shared state logic. At `0x0c0e586e` the caller reads the temperature as a signed halfword.

### Temperature field

At `0x0c07dd0c` the code compares the unsigned input `x` first with the immediate `0x061f`, then with entries 1–90 of the descending little-endian halfword table at `0x2c1d8260` (file `0x1c0260`). For the **first** index `i` satisfying `x >= table[i]`, the stored value is `i - 20`. There is no interpolation. At `0x0c07ddd8` a miss yields `0x00ff`, not `0xffff`. The converter writes the optional class byte and temperature halfword at `0x0c07dd4a..0x0c07dd50` and returns zero.

| Input | Halfword | Interpretation |
| --- | --- | --- |
| ≥ `0x061f` | `0xffec` | −20, including inputs above the table |
| `0x0352` | `0x0019` | +25 |
| `0x00df` | `0x0046` | +70 |
| < `0x00df` | `0x00ff` | 255, outside the table, not a measured temperature |

### Class and history

The class depends on the input **and** three state bytes: C = `0x200cef84`, W = `0x200cef83`, H = `0x200cef85`. The table assumes each is 0 or 1. Bounds are inclusive. These are numeric classes, not measured charging limits.

| Input | Action and resulting class |
| --- | --- |
| ≥ `0x620` or ≤ `0x134` | Class 3. Increment byte `0x200cef9a`. If its **old** value exceeds 3, set flag `0x200cef82` (`0x0c07dd58`). From zero this first happens on the fifth consecutive call in this range. |
| `0x538..0x61f` | Set C; class 3. |
| `0x3fd..0x537` | Class 3 if C is set and input > `0x526`; otherwise clear C and use class 0. |
| `0x20f..0x3fc` | Class 2 if W is set and input ≤ `0x22c`; otherwise clear W and use class 1. |
| `0x18f..0x20e` | Set W. Class 3 if H is set and input ≤ `0x19a`; otherwise clear H and use class 2. |
| `0x135..0x18e` | Set H; call `0x0c087c5c` with the signed low byte of the temperature; class 3. |

Each interior input (`0x135..0x61f`) clears the out-of-range count and flag at `0x0c07dd40`. Unexpected nonbinary values in the tested C/W/H branch can yield class 4. Example: `0x537` maps to 0 °C. With C clear it produces class 0; after `0x538` it still produces class 3 until the input falls to `0x526` on this branch. The class getter at `0x0c07de2c` has consumers at `0x0c075f58` and `0x0c075f7a`; they treat class 3 separately. This does not by itself establish the physical current or a shutdown temperature.

## Case input: interrupt followed by timed sampling

The code establishes a binary case-related input. It does not identify a Hall sensor, distinguish a lid from a docking contact, or establish which physical position reads high.

- **Read and startup.** GPIO ID `0x51` takes the special branch at `0x0c097384` to `0x0c0a1a54`, which tests bit 12 (mask `0x1000`) of register ID `0x3048`. At `0x0c07f680`, startup clears the saved byte S at `0x200c81c3`, makes up to 25 reads and requests a delay of 10 after each miss. The first high sets S and ends the loop. The getter is `0x0c07f6c4`.
- **Arm and dispatch.** At `0x0c07f6e4` the code installs handler `0x0c07f539` with polarity field `S XOR 1`. The handler clears the callback and, like initialization, creates the timer if needed (handle at `0x200d21d0`, callback pointer `0x0c07f585` at `0x2c1d8324`). Both paths reach `0x0c081228`, which posts event `0x15`. The registration at `0x0c08145a` points to `0x0c080141`. Its helper `0x0c07f6d0` starts the timer with **20 ticks** if the handle exists.
- **Count.** At `0x0c07f584` the saved state selects the threshold and repeat interval **before** the GPIO read. A high increments byte `0x200d21d4` and clears `0x200d21d5`; a low does the reverse. Below threshold the timer restarts at `0x0c07f5cc`. A level reversal restarts the consecutive count, not the initial 20-tick delay.

| Saved S | Identical samples needed | Repeat delay | First timer start to stable decision, no bounce |
| --- | ---: | ---: | ---: |
| 0 | 10 | 15 ticks | 20 + 9 × 15 = **155 ticks** |
| 1 | 30 | 20 ticks | 20 + 29 × 20 = **600 ticks** |

The 1,000 at `0x2c24ca18` feeds the tick setup at `0x0c1adcb8` and the divider at `0x0c1af290`. This is consistent with nominal 1 ms ticks. The sums exclude queue latency, scheduler jitter and contact bounce. A blanket “150 ms in, 600 ms out” misses the first timer delay and assumes an unverified physical mapping.

At threshold, the high branch calls `0x0c13f850`, the low branch `0x0c13f7f0`. Only when the byte read by `0x0c07afbc` (`0x200ce810`) is zero **and** the sampled level differs from S does the code change S. On that transition, it calls `0x0c077b00` with 2 for high or 3 for low, then `0x0c07fdfc(2)`. Even if the transition is suppressed, `0x0c07f624..0x0c07f646` clears both counters and rearms the callback with the polarity field opposite the sampled level.

## Verification

Check the main instruction and LUT anchors with `python3 analysis/verify_peripherals.py unpacked.bin`. It uses the Python standard library and does not execute the target.
