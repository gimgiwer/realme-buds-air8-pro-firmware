# Initialized pilot audio, ANC capture and capsensor state

[Русский](init-peripheral-tail.ru.md) · [Initial data map](init-data-map.md) · [Earlier ANC and hearing data](init-peripherals.md) · [Capacitive sensing](capsensor.md)

In **1.1.0.90** this pass assigns **166 bytes in 16 non-overlapping spans** within `0x2403f0..0x240818` and `0x243908..0x243a7c`. These are stored main MCU initializers, not post-boot readbacks. All file ranges refer to the unpacked image and are half-open. Convert a main initializer by `file = 0x23e104 + (RAM − 0x200c8180)`. This does not extend the preceding spatial coefficient slice or assign a role to unrelated control tables.

See also: [Audio and peripheral initialization records](init-audio-peripheral-state.md).

See also: [ANC-assist FIR banks and rate selectors](xip-dsp-coefficient-banks.md).

## Pilot audio and allocation hooks

| File range | RAM start | Evidence |
| --- | --- | --- |
| `0x2406f0..0x24070c` | `0x200ca76c` | Two 32-bit pilot-path selectors, both initially 1. `0x0c0e3910..0x0c0e391a` chooses between position pairs; `0x0c0e3970..0x0c0e398e` selects configuration operands. Five following 32-bit working scalars are initially float32 1.0. Code at `0x0c0e3bc0..0x0c0e3c08` writes all five. At `0x0c0e42c8` one is read as a signed floating-point value; the same path can clear another. These fields are observed state and operands, not five enabled pilot tones. |
| `0x24070c..0x24071c` | `0x200ca788` | Capture EQ hooks: allocate `0x0c0e4385`, zero-allocate `0x0c0e4331`, free-like hook `0x0c0e432d` and a null diagnostic hook. The initializer at `0x0c0e440c..0x0c0e4438` passes the same four-word record to five EQ creations. The helper uses +0 for allocation at `0x0c1b4958` and checks +0x0c before any optional diagnostic call at `0x0c1b4948`. A checked caller supplies 32 kHz and 240 samples at `0x0c0f7860..0x0c0f7866`. |
| `0x2407a4..0x2407b0` | `0x200ca820` | Three hooks for the ANC-assist resampler: `0x0c0f598d`, `0x0c0f56d1`, `0x0c0f55c1`. Init passes the table at `0x0c0f5d12..0x0c0f5d18`; the resampler constructor calls +4 at `0x0c0ddfd2..0x0c0ddfd8`. |
| `0x240800..0x24080c` | `0x200ca87c` | Separate ANC core allocator hooks: `0x0c0f6f11`, `0x0c0f6e31`, `0x0c0f6dd1`. Init supplies the record at `0x0c0f6eb4..0x0c0f6ebc`; constructor `0x0c1b49c4` calls +4 and destructor `0x0c1b4d40` calls +8. |

The allocation implementations use different arenas. The capture EQ initializer clears `0x1964` bytes at `0x0c0e43e4..0x0c0e43ee`; the ANC-assist resampler setup clears `0x9400` at `0x0c0f5cf2..0x0c0f5cf8`; the separate ANC core setup clears `0x5400` at `0x0c0f6ea4..0x0c0f6eae`. The three stored free-like targets above are bare `bx lr` stubs. A call to one of them does not reclaim a single block; this does not establish that the arenas are never reset or released elsewhere.

## ANC-assist capture sizing and lane selection

| File range | RAM start | Evidence |
| --- | --- | --- |
| `0x2407bc..0x2407bd` | `0x200ca838` | Mode byte initially 8, read to select a preparation branch at `0x0c0f5844..0x0c0f5868`. |
| `0x2407c0..0x2407d0` | `0x200ca83c` | Four words initially **28,800, 5, 120, 3**: capture allocation byte count, stream channel count, resampler block length and another sizing multiplier. The allocation and channel count are read at `0x0c0f5bb0..0x0c0f5bb4` and `0x0c0f5bda..0x0c0f5be8`; sizing at `0x0c0f58c0..0x0c0f58e8` can replace the corresponding values. |
| `0x2407d0..0x2407d2` | `0x200ca84c` | Two branch bytes, both initially 1. Preparation overwrites both at `0x0c0f581e..0x0c0f5822`; another path checks both at `0x0c0f5c90..0x0c0f5c9c`. |
| `0x2407d4..0x2407e0` | `0x200ca850` | Three words initially **16,000, 8,640, 16,000**: alternate rate input, staging allocation byte count and working rate. The first can replace the third at `0x0c0f5900..0x0c0f5906`. The staging allocator reads the middle field at `0x0c0f5b0a..0x0c0f5b14`, and the stream setup reads the working rate at `0x0c0f5bdc..0x0c0f5be8`. |
| `0x2407e0..0x240800` | `0x200ca85c` | Eight lane-selection words initially 5. The routine at `0x0c0f6b18` writes 5 to all eight and conditionally replaces entries while walking a channel bitmap. The deinterleaver at `0x0c0f6960` reads these positions; on the traced signed-halfword branch it advances the source by twice the active channel count. Neither the common seed 5 nor the eight stored words identifies eight microphones or a physical lane map. |

The stored capture sizes describe different fields from different code paths. The current stream rate and length can be rewritten or selected by setup; the initial values are not proof of a measured capture buffer or a fixed latency.

## Capacitive gesture and wear calibration

| File range | RAM start | Evidence |
| --- | --- | --- |
| `0x243931..0x243934` | `0x200cd9ad` | Three bytes initially **−1, 1, 1**. The first is loaded signed at `0x0c10d204`; a negative value bypasses a prior-lane test. The next two are checked or cleared in the slide-state branch at `0x0c10d320..0x0c10d33a`. |
| `0x243938..0x243939` | `0x200cd9b4` | Initially 1, consumed and cleared at `0x0c10c738..0x0c10c746` as a one-shot wear baseline gate. |
| `0x24393a..0x243940` | `0x200cd9b6` | The initial 16-bit elapsed scale is **25**. The gesture path multiplies a counter difference by it at `0x0c10b930`. The following float starts at **15.0** and is compared with a slide difference at `0x0c10d44e..0x0c10d45c`. The normal sensor-thread setup supplies 25 and replaces the float with **17.0** at `0x0c10b76e..0x0c10b778`. The initial threshold is not necessarily the working threshold. |
| `0x243940..0x243943` | `0x200cd9bc` | Three gesture baseline flags, initially **1, 0, 0**. The indexed routine tests and clears a flag at `0x0c10d040..0x0c10d04e`; a separate path clears all three at `0x0c10b94e..0x0c10b950`. |
| `0x243944..0x24394c` | `0x200cd9c0` | Two float32 smoothing constants, approximately **0.99 and 0.01**. The selected branch at `0x0c10d100..0x0c10d10c` multiplies one working term by 0.01 and accumulates the other times 0.99. These are digital coefficients, not time units. |
| `0x243958..0x24395f` | `0x200cd9d4` | First seven bytes of lane state array A, all initially 1. |
| `0x243968..0x24396f` | `0x200cd9e4` | First seven bytes of lane state array B, all initially 1. |

The routine at `0x0c10ed70..0x0c10ed74` loads both lane bases. It traverses indices 0–2 together and explicitly reads indices 3–6; representative reads are at `0x0c10ede0..0x0c10ee52`. The byte immediately after the seven verified entries of each array is not annotated. The arrays describe software lane state, not calibration results or electrode labels.

Run `python3 analysis/verify_init_peripheral_tail.py unpacked.bin`. It validates the sample hash, initializer values, selected code and literal anchors, and the range manifest. It does not execute firmware.
