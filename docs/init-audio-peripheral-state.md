# Initialized ANC registrars and call-audio state

English | [Русский](init-audio-peripheral-state.ru.md) · [Initialized data map](init-data-map.md) · [ANC initialization](init-peripherals.md) · [CP call plugin](cp0-code.md)

Six half-open spans identify **60 bytes** of stored main initialized data in firmware **1.1.0.90**. File addresses are unpacked offsets; conversion is `file = 0x23e104 + (RAM − 0x200c8180)`. The analysis reads the static image, not post-boot RAM.

| File span | RAM start | Structure |
| --- | --- | --- |
| `0x24223c..0x242244` | `0x200cc2b8` | ANC-assist pair for key `wd` |
| `0x242244..0x24224c` | `0x200cc2c0` | ANC-assist pair for key `kws` |
| `0x24224c..0x242254` | `0x200cc2c8` | ANC-assist pair for key `pnc_adapt_anc` |
| `0x24225c..0x242264` | `0x200cc2d8` | ANC-assist pair for key `custom_leak_detect` |
| `0x242548..0x242558` | `0x200cc5c4` | Call-plugin stored format fields and channel-map pointer |
| `0x242560..0x24256c` | `0x200cc5dc` | CP three-word bin-edge record for two magnitude estimates |

See also: [Wind and KWS callbacks: masks and PCM](xip-wd-kws-local-callbacks.md).

See also: [Eight ANC-assist modules: setup masks and frame rates](assist-registration.md).

## Both words in the ANC-assist pairs have consumers

The ANC-assist registration sequence at `0x0c0f7d38` reaches all four initializers, with `kws` reached via the call at `0x0c0f6daa`. Each initializer loads the initializer pair and a name, then calls the same two registrars.

| Key | Pair load | First table | Second table |
| --- | --- | --- | --- |
| `wd` | `0x0c0f7c66` | `0x2c21d92c` | `0x2c21d938` |
| `kws` | `0x0c0f7d0a` | `0x2c21d978` | `0x2c21d958` |
| `pnc_adapt_anc` | `0x0c0f7d86` | `0x2c21d9a4` | `0x2c21d984` |
| `custom_leak_detect` | `0x0c0f7f36` | `0x2c21d9d0` | `0x2c21d9b0` |

- The first registrar reads +0 from the initializer at `0x0c0f622e` and stores that pointer in the indexed table at `0x200e7178`. The selection-bitmap loop at `0x0c0f55d0..0x0c0f55e6` can call the first entry of each selected, non-null table.
- The second registrar reads +4 from the initializer at `0x0c0f61fa` and writes it into `0x200e70f4`. Its ordinary dispatch at `0x0c0f64da..0x0c0f64ec` calls table +`0x10` to check the rate before calling table +`0x1c`. The four checked +`0x10` entries all return 16,000. The separate handler and selection gates still matter; the names and callbacks alone do not prove four active features, a measured capture rate, or the extent of the target tables. The already identified `0x242254..0x24225c` leakage ratio lies between the pairs and is not included again.

## Call configuration stored in the image versus supplied by setup

The plugin resolver returns the descriptor at `0x2c21e5d4`. Its second word points to the configuration base `0x200cc5b8`. The fields below are an exact subset of that configuration. Only these fields are newly annotated.

| Relative to configuration base | Stored | Consumer |
| --- | --- | --- |
| +`0x0c` | 16,000 (word) | CP init reads the sample rate at `0x0020773a` and accepts 8,000 and 16,000. |
| +`0x10`, +`0x12` | 256, `0x0200` (two halfwords) | CP reads the frame-size and format fields at `0x002077c0` and `0x0020774a` respectively. |
| +`0x14`..+`0x17` | 4, 1, 1, 16 (four bytes) | CP checks the input count and three subsequent fields at `0x00207754`, `0x002077a2`, `0x002077aa`, and `0x002077b2`. |
| +`0x18` | Pointer `0x2c21e5e0` | CP reads it at `0x0020775c` and checks four halfword channel codes stored as `1, 2, 0, 0x0101`. These codes are not physical microphone labels. |

The ordinary call setup extracts both descriptor pointers at `0x002b2ca8`. Before invoking the plugin init at `0x002b2d28`, it overwrites the duration and input bytes at `0x002b2cca..0x002b2ccc` and the rate and frame fields at `0x002b2ce0..0x002b2ce2`. In particular, stored 256 samples at 16 kHz is a 16 ms initializer, not proof it is used instead of the [checked 15 ms call path](call-audio.md).

## One set of spectral edges for two comparisons

Two calls at `0x00204c14` and `0x00204c26` pass the same three words **4, 16, 32** and the explicit output count **2** to `0x002080b4`. The first loop sums squared real and imaginary parts from bins **4–16 inclusive**. The second moves from the previous upper bound plus one to the next bound, so it sums **17–32 inclusive**, not 16–32. Each sum is divided by its bin count, square-rooted and scaled by a common factor: the float constant approximately **1.46**, divided by `sqrt(2 × (N − 1))`, where N is the input size argument. The square-root implementation at `0x002081d8` uses `VSQRT` on nonnegative values. The caller compares the **first** result of each estimate, multiplying one by two at `0x00204c32..0x00204c36`. No frequency in hertz or user-facing preset follows from these bin numbers alone. Code and addresses here refer to CP slot 0.

The nearby original gap `0x242da8..0x242db0` is not counted: the two aligned words point into Elevoc metadata, but the inspected call path did not establish a consumer. The zero at `0x243908..0x24390c` is not attributed to [tanh interpolation](init-audio-state.md): the previously verified neighboring read ends before it.

Reproduce with `python3 -B analysis/verify_init_audio_peripheral_state.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_init_audio_peripheral_state.py) verifies the exact digest, data and instruction anchors without running the firmware.
