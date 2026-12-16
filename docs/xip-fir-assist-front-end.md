# Main XIP: FIR-assist registration and five-lane high-pass front end

[Русский](xip-fir-assist-front-end.ru.md) · [Local rate dispatch](xip-assist-rate-dispatch.md) · [Sensor FIR-LMS callbacks](sensor-callbacks.md)

Firmware 1.1.0.90 contains a Main MCU module registered as `fir_lms`. Its local frame callback high-pass filters five binary32 lanes and copies them into one planar buffer. The filter here is two fixed biquads per lane, not the sensor's adaptive FIR-LMS update. This pass stops at the local handoff and does not establish a live route, physical channel identity or acoustic effect.

## Registration, mask and rate

At `0x0c0f79e4`, registration loads the NUL-terminated name `fir_lms` and the initialized pair at `0x200cbcb4` (file `0x241c38`). The call at `0x0c0f79f0` supplies the pair to `0x0c0f621c`, which reads its first word at `0x0c0f622e`. The call at `0x0c0f79fe` supplies the same pair to `0x0c0f61f4`, which reads the second word at `0x0c0f61fa`. These store the two table pointers separately.

| Pair word and slot | Table address | Slot file offset | Stored Thumb pointer | What the linked callback does |
| --- | --- | --- | --- | --- |
| First, +0 | `0x2c21d8c8` | `0x2058c8` | `0x0c0f727d` | Sets shared ANC configuration +0x4c to 1 and returns `0x000c0007`. |
| Second, +0x10 | `0x2c21d8a8` | `0x2058b8` | `0x0c0f7275` | Returns 32,000. |
| Second, +0x1c | `0x2c21d8a8` | `0x2058c4` | `0x0c0f744d` | Runs the local frame callback below. |

The first callback reads the shared config through `0x0c0f70e8` and stores a full word at `0x0c0f7288`. The common reducer `0x0c0f55c4` calls table +0 only for selected populated rows, ORs each return at `0x0c0f55e8`, then retains the low 20 bits at `0x0c0f55f0`. The FIR row by itself contributes bits **0, 1, 2, 18, 19**; this is neither the complete reduced mask for other selected modules nor an assertion that those channel positions really ran. The separate rate dispatch compares the second table's +0x10 return against the target rate before invoking +0x1c. This row can match the 32,000 branch, not the 16,000 branch.

## Five independent filter states

The local setup call at `0x0c0f7866` passes 32,000 and 240 to `0x0c0e43d8`. It zero-initializes one temporary config, fills it once, and calls the same EQ constructor five times at `0x0c0e442e`. The five returned objects go into a pointer array at `0x200deae0`. The constructed preset has bypass 0, overall gain input 0 dB and a count of **two** sections. Both 24-byte section slots set type 3, frequency 50 Hz, gain field 0 and Q from binary32 word `0x3f34fdf4` (about 0.707). A separate object is created for each lane; the same coefficient inputs are not shared filter history.

The existing [EQ constructor and type dispatch](xip-audio-state-islands.md#adjacent-ordinary-playback-eq) are reused, but the FIR-assist profile is not a call downlink preset. Constructor `0x0c1b4938` stores the sample rate and frame count and sets the EQ's internal lane count to 1. Configuration at `0x0c0e1a20` stores an exact unity overall multiplier for the zero-gain input: the upper-RAM exponent helper `0x0035edf8` produces the binary32 bit pattern `0x3f800000` for zero. Type 3 selects `0x0c0e15b2` through the table at `0x0c0e13e4`. Its gain field is not used in that type's coefficients.

With ideal sine and cosine, let a = sin(w)/(2Q), c = cos(w), and w = 2π·50/32000. Each section has b = ((1+c)/2, −(1+c), (1+c)/2)/(1+a) and denominator d = (1, −2c/(1+a), (1−a)/(1+a)). The runtime five-word coefficient order is b0, b1, b2, −d1, −d2. The two-section cascade has an ideal DC zero, unity at Nyquist and amplitude Q², about **0.49985** (−6.02 dB), at 50 Hz. This is a calculation for the nominal preset, not a measured frequency response or a precision claim about the target's trigonometric routines.

## In-place frame processing

The callback at `0x0c0f744c` continues on the normal branch with a nonzero +4 word in the lookup result for `anc`. It gathers **one + one + one + two** lane pointers from groups at descriptor offsets +0, +8, +0x10 and +0x18. It passes the five pointers and **240 samples per plane** at `0x0c0f7488`. The separate word at descriptor +0x24 is retained for the final local handoff; it does not set the filter or copy length here.

In `0x0c0e445c`, five pointer slots are paired in order with the five EQ objects. The float worker `0x0c0e1dc4` uses each input pointer as both source and destination and calls `0x0c1b64e0` with that object's single internal lane and two-section state. The veneer leads to `0x0035d460`; for this two-section setting the branch at `0x0035d47e` selects `0x0035d5f6`. The upper-RAM kernel reads five coefficients and four previous x/y values per section, stores updated history at `0x0035d752..0x0035d760`, and uses the first section's output as the next section's input at `0x0035d772`. Neither the filter nor the following copy converts these float samples to integer PCM.

The loop at `0x0c0f7490..0x0c0f74a4` copies five **960-byte** planes to `0x200f1050`, advancing the destination by 960 after each byte copy. In a synthetic layout, labeled planes A, B, C, D, E start at byte offsets **0, 960, 1920, 2880, 3840** respectively, for **4,800 bytes** total. This is a 240-sample, nominal 7.5 ms block at the local 32,000 rate. The callback then passes the contiguous base and saved descriptor word at `0x0c0f74b8`; the downstream path is outside this note. A separately recovered [sensor FIR-LMS](sensor-fir.md) also has 240-sample frames, but equal dimensions and the shared name do not identify the same filter or prove a live handoff.

## Checked file spans

| Half-open unpacked range | Verified component |
| --- | --- |
| `[0x0c97c8,0x0c97cc)` | Binary32 angle scale, shared by the coefficient builder. |
| `[0x0cc440,0x0cc45c)` | Seven setup literals, including 50 Hz, Q and the five-context array pointer. |
| `[0x0cc47c,0x0cc480)` | The processing loop's independent reference to that same array. |
| `[0x0df298,0x0df29c)` | First callback's return word. |
| `[0x0df4cc,0x0df4dc)` | Four local frame-worker pointers, including the planar destination. |
| `[0x0dfa08,0x0dfa14)` | Registration's three directly loaded words. |
| `[0x19ed8c,0x19eda5)` | Exact frame-worker name with NUL. |
| `[0x1a86cc,0x1a86d4)` | Exact module name with NUL. |
| `[0x2058b8,0x2058bc)`, `[0x2058c4,0x2058c8)`, `[0x2058c8,0x2058cc)` | The three verified table slots, not the intervening fields. |
| `[0x241c38,0x241c40)` | Two initialized table pointers in registration order. |

The 12 ranges cover **121 bytes**. The frame-worker diagnostic call at `0x0c0f74c6` reaches the established terminal routine `0x0c1b60c0`; it does not reach the following literal pool. Run `python3 -B analysis/verify_xip_fir_assist_front_end.py unpacked.bin` with Capstone 5. The [checker](../analysis/verify_xip_fir_assist_front_end.py) pins the stock image and verifies the local path and numeric examples without executing it.
