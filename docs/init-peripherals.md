# Initialized hearing, ANC and A2DP data

[Русский](init-peripherals.ru.md) · [Initial data map](init-data-map.md) · [Hearing and ear scan](hearing-and-ear-scan.md) · [Sensor result routing](sensor-results.md)

For **1.1.0.90**, the original twelve non-overlapping ranges cover **6,980 of 10,016 bytes** in `0x23e438..0x23ec2c` and `0x2403f0..0x24231c`: **388 structurally characterized bytes** and **6,592 bytes** in two configuration blocks. These are outer bounds: the [316 bytes of identified ANC-assist fields](assist-config-coverage.md) are part of those 6,592 bytes, not additional data. These are **stored initializers**, not live values. All file ranges refer to the unpacked image and are half-open. Main initialized data is mapped by `file = 0x23e104 + (RAM − 0x200c8180)`.

See also: [Audio data near the end of XIP](xip-audio-tail.md).

See also: [Initialized audio registry data](init-audio-state.md).

## Hearing and ear scan

| File range | RAM start | Evidence |
| --- | --- | --- |
| `0x23e438..0x23e439` | `0x200c84b4` | Byte initially 3. The message handler decrements it at `0x0c08c424..0x0c08c42c` and restores 3 at `0x0c08c436..0x0c08c43a`. This is a counter, not a physical timeout. |
| `0x23e44c..0x23e4ec` | `0x200c84c8` | Ten 16-byte EQ input records. The path at `0x0c08eb80..0x0c08eb98` iterates exactly ten times and appends 24 output bytes per record. The initial frequencies are **500, 1000, 2000, 5000 and 8000 Hz**, then the same five again; type 1, gain 0 and Q ≈0.707. An alternate branch overwrites the ten gain fields at `0x0c08ebe0..0x0c08ebea` after two compensation calls. |
| `0x23e6d4..0x23e738` | `0x200c8750` | A 32-bit count (initially 6) followed by six 16-byte EQ records. The first loop writes the count at `0x0c08e9e4` and uses it at `0x0c08ea2c`. |
| `0x23e960..0x23e9c4` | `0x200c89dc` | Second count-and-six-record area. The second loop writes the count at `0x0c08ea72` and uses it at `0x0c08eac4`. |
| `0x23ec2a..0x23ec2b` | `0x200c8ca6` | Ear-scan stage-gate byte, initially 1. Start sets it at `0x0c092804`; a scan path tests it at `0x0c0925fa`. This is not a fit result. |

Both six-record areas start with type 1, gain ≈20.1, Q ≈0.707 and frequency values **100, 200, 600, 800, 1000 and 2000 Hz**. A separate controlled branch copies 96 bytes into each array at `0x0c08eb08..0x0c08eb1a`. The conversion helper at `0x0c0ddedc` reads each 16-byte record as type byte, gain, frequency and Q-like scalar, divides the frequency by the supplied rate (44,100 at these call sites), and forwards the values to the coefficient builder. These bands are distinct from the test tones and from the 12 ear-scan result records. No role is assigned to the unused tails between these proven record ranges.

## ANC configuration and capture controls

| File range | RAM start | Evidence |
| --- | --- | --- |
| `0x240818..0x240820` | `0x200ca894` | Two words used during registration of the named `anc` module at `0x0c0f719c..0x0c0f71ba`. These are the descriptor pair, not part of the setter's copy span. |
| `0x240820..0x241bf4` | `0x200ca89c` | 5,076-byte stored ANC configuration. The setter at `0x0c0f7650..0x0c0f7658` copies exactly `0x13d4` bytes into this base. Capture setup at `0x0c0f77dc..0x0c0f77e6` stores the configuration pointer at `0x200f6ca0+4`. The descriptor goes into the capture setup structure at `0x0c0f7828`, then to `0x0c110490`. The intervening call with arguments `0x23` and 4 returns at the common helper's initial mask gate: a 32-bit register shift of 1 by 35 at `0x0c0fee3e` yields zero and takes the return branch at `0x0c0fee4a`. It does not send the blob. |
| `0x241c2c..0x241c2e` | `0x200cbca8` | Two bytes at +0x38 and +0x39 of `0x200cbc70`, both initially 1. The setters at `0x0c0f766e..0x0c0f767c` and `0x0c0f76b8..0x0c0f76c2` update them; one branch requires both nonzero. The initial flags do not show that capture ran. |
| `0x241c50..0x24223c` | `0x200cbccc` | Separate 1,516-byte `AncAssistConfig` block. Getter `0x0c0f70e8` compares the result from `0x0c0e25b4` against `0x5ec` before returning this base. The attach path `0x0c0f70d6` → `0x0c0e21c4` stores the pointer in the context. The size is backed by the compiled getter and its matching diagnostic, not inferred from proximity to the next object. |
| `0x242254..0x24225c` | `0x200cc2d0` | Two float32s, initially 1.0 and 2000.0. The leakage callback reads the second as the numerator at `0x0c0f7e74..0x0c0f7e80`, divides it by the mean recovered from the two result slots, and stores the quotient in the first at `0x0c0f7e90`. The numerator is distinct from the later integer threshold 39,999; neither field is a physical measurement stored in the initializer. |

The two large configuration ranges are backed by consumer lengths. Their internal fields are not all named or assigned units. This analysis does not measure ANC performance or establish which configuration values are reached on a specific unit.

## A2DP state

| File range | RAM start | Evidence |
| --- | --- | --- |
| `0x242314..0x242318` | `0x200cc390` | Cached float32 tuning ratio, initially 1.0. Code at `0x0c101612` stores the candidate; `0x0c1030a0..0x0c1030aa` compares it with the current context ratio. This word is separate from the neighboring latency-factor initializer. |
| `0x242318..0x24231c` | `0x200cc394` | State word initially `0xffffffff`. Predicate `0x0c10179c..0x0c1017a6` returns 0 exactly for that sentinel and 1 otherwise. The A2DP path can replace the word at `0x0c102812`. It is not a measured latency. |

Run `python3 analysis/verify_init_peripherals.py unpacked.bin`. It verifies the fixed sample, span geometry, instruction and literal anchors, and selected initializer values; it does not execute the firmware or print either configuration payload.
