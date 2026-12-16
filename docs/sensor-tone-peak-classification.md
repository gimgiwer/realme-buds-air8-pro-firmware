# Sensor hub: per-input tone peak classification

English | [Русский](sensor-tone-peak-classification.ru.md) · [Event states and hybrid hold](sensor-event-state-labels.md) · [Event records and detector gates](sensor-frame-processing.md)

Static evidence from stock firmware **1.1.0.90**. Spans are half-open offsets in the unpacked image. This report follows finite nonnegative spectral powers and the ordinary 256-point window. It does not identify microphones, map acoustic limits or establish that a detector ran on the earbuds.

## Two inputs and a separate combined result

The local event constructor at `0x004c87cc` receives the live configuration at `0x2031b554`. It passes configuration subrecords **+0x130** and **+0x144** to `0x004cc490` at `0x004c89fc` and `0x004c8a46`. Each tone object's **+0x14** keeps the corresponding subrecord pointer. These are live parameter accesses, not inferred flash or application defaults.

In the observed one-lane layout, the two calls at `0x004c8e74` and `0x004c8ea8` invoke `0x004cc558` with different objects from event context **E+0xc8/E+0xd0**, and with scalar power vectors from **E+0x68/E+0x74**, respectively. The dispatcher takes each loop's count from its corresponding input group. It stores the first and second return values in **E+0xc4/E+0xcc**. The diagnostics label these logical inputs **FF** and **FB**, using those return values to index the previously mapped table at `0x20306a78`. This worker returns only **1** or **2**, labeled `NORMAL` and `HOWLING` in that table. The other stored strings, `INVALID` and `DUALPEAK`, are not additional results produced by this worker.

The [separate hybrid decision](sensor-event-state-labels.md#hybrid-tone-hold) at `0x004cca10` reads each tone object's status byte **+0x05** and the bin index represented as binary32 at **+0x10**. It compares indices directly, not peak magnitudes or frequencies in Hz, and adds its own hold state. That state is separate from the per-input code. The wind call just after it tests byte **+0x04**, not **+0x05**, of the first object's record; the noise and environment detectors have their own inputs and status fields.

## Peak, background and harmonic gates

The two callers supply the FFT length from **E+0x40**. At the observed length **256**, the search at `0x004cc576..0x004cc6ba` examines bins **10 through 127**. It starts at zero and moves the winning index only for a strictly greater value, so positive ties retain the earlier bin. With no positive value the initial index stays zero. At `0x004cc6bc` the peak is scaled by **2⁻²³**. This branch stores that power at object **+0x0c** and the selected index as a float at **+0x10**, not an interpolated frequency.

For a nonzero selected bin **k** in the configured inclusive range **low..high**, with **k ≥ 10**, the following describes the nominal decision. Here **power** is the original scalar vector and **floor** is the binary32 threshold at configuration **+0x10**; the bound words are at **+0x04/+0x08**. The background below the peak uses bins **4 through k−4** inclusive, i.e. **k−7** bins. The compiled arithmetic adds a binary32 epsilon of about **1e−7** to that denominator. The harmonic is actually read only while **k ≤ 62** at this FFT length; on the other nominal path it remains zero. When the peak index is outside the configured range, the worker returns 1 regardless of the other tests.

```text
k = first bin with largest positive power in [10, 128), or 0
if k == 0 or k < low or k > high: return 1
P = power[k] * 2^-23
B = (sum(power[4..k-4]) * 2^-23) / (k - 7 + 1e-7)
H = power[2*k] * 2^-23 if k <= 62 else 0
status = 2 if P > 100*B and P > 4*H and P > floor else 1
```

The comparisons at `0x004cc988`, `0x004cc9c2` and `0x004cc9d2` are all **strict** on the positive outcome. In particular, `0x004cc9ca` transfers the harmonic comparison flags to the CPU before the absolute-floor comparison changes the floating-point flags. The conditional move at `0x004cc9d8` uses the former flags; the transfer at `0x004cc9da` sets up the second conditional move. This is a conjunction, not a choice between the two thresholds.

For example, use synthetic scaled powers of 1 in bins **4–28**, a peak of **120** at **k=32**, a configured range admitting k and a floor of **90**. With scaled bin **64** equal to **29**, all three power gates pass and the code is **2**. With bin **64** equal to **30**, the harmonic comparison is equal and the code is **1**. The examples describe arithmetic, not recorded audio.

## The histories do not substitute for the gates

The two three-element histories pointed to by object **+0x1c/+0x20** shift forward and append a log-like score and the selected-bin float, respectively, at `0x004cc6c4..0x004cc736`. For positive normal binary32 **P**, the score uses **m** from the bits of P with the exponent replaced by 126, stripping the original exponent and sign. It combines the unsigned bit pattern of P scaled by **2⁻²³**, a linear term in m and a reciprocal term. Using rounded decimal constants, the stored score is approximately **3.0103 × (u − 124.22552 − 1.49803m − 1.72588/(m + 0.35208872))**, where **u** is that scaled unsigned bit pattern. The decision consumes **P, B, k, H** and the configured floor, not this history score. The extra sums over **k/2−8 through k/2+8** (integer k/2) and **k+8 through k+20**, when their paths are reached, feed diagnostic operands rather than the return decision; the actual harmonic comparison uses the single bin **2k**.

## Code and data spans

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| `[0x1f40c0, 0x1f40c4)` | 4 | Independent zero literal for the initial peak scan. |
| `[0x1f41f0, 0x1f421c)` | 44 | Eleven directly loaded binary32 words: scan/sum zero, scale, five log-score constants, epsilon, two diagnostic scales and background multiplier. |

The checker verifies **48 new bytes**. The status table, the format strings and the already mapped worker are not counted again. Synthetic examples and static instruction checks run without executing firmware.

```sh
python3 analysis/verify_sensor_tone_peak_classification.py unpacked.bin
```
