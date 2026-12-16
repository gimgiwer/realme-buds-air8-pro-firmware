# Sensor hub: frame overlap and event outputs

English | [Русский](sensor-frame-processing.ru.md) · [Capture and CP routing](sensor-callbacks.md) · [Event and wind analysis](sensor-wind-event.md) · [FIR stages](sensor-fir.md)

This note follows one static path in **1.1.0.90**. It distinguishes window history, the **20-byte per-frame control area** read by FIR-LMS, and the optional **52-byte event result**. Neither record is a Bluetooth packet. No target code was run.

See also: [Leakage detection by power ratio](sensor-leak-power-ratio.md).

## The next frame retains raw samples

The detector dispatcher at `0x004c8cac` calls the same transform helper `0x0054eb04` from `0x004c8d16/0x004c8d96/0x004c8e16`. These three call sites pass stride 1. Each uses its own history pointer from the buffer groups at `E+0x60/+0x6c/+0x78`, where E is the event context. The allocation size at `0x004c8a62..0x004c8a68` is four bytes times (FFT length − hop), or **544 bytes** at the observed 256/120 configuration. The allocator clears the storage when it is created. The first 70 eligible event calls skip analysis, so their resampled audio does not populate this particular history.

Let `h[0..135]` be the old history, `x[0..119]` the new block at 16 kHz. The helper does the following before the power calculation:

1. **Join:** copy 136 history samples at `0x0054eb2a..0x0054ebac`, then append 120 samples at `0x0054ebac..0x0054ec62`. The unwindowed workspace is `z = h || x`.
2. **Retain:** at `0x0054ec62..0x0054ecf0` copy `z[120..255]` back over history. This equals the old history's last 16 samples followed by all 120 new samples. For contiguous analyzed blocks the overlap is **136 samples (53.125% of the window)**.
3. **Window and transform:** at `0x0054ecf4..0x0054edd4` multiply workspace samples by the [window coefficients](sensor-wind-event.md). The retained samples were copied before this step and are not multiplied again in storage.
4. **Scale:** `0x004cda28` multiplies its input by `1/N` before branching to `0x004cdb18`. The caller scales the packed output by N at `0x0054ede8..0x0054ee72`; the two factors nominally cancel. The next helper `0x00542218` receives 1.0 for this path, and the power routine `0x0054f26c` consumes the result. This is analysis with overlap, not overlap-add reconstruction of output PCM.

## Control record versus event result

Call `0x004c067a → 0x004c9838` passes R at `0x2031b758` as its fourth argument and C as its fifth. R is the 52-byte result area. C is the 20-byte control area carried with the audio to the FIR worker. Do not assign type names to fields just because a value looks like a float or a flag.

| C offset | Confirmed writes and observations |
| --- | --- |
| `+0..+3` | `0x004c943a..0x004c9442` seeds bytes `01 01 00 01`. Under the non-bypass branch, several tests can clear bytes 0 and 1 together or clear byte 3 (`0x004c9634/0x004c96b8/0x004c979a`). The outer function also clears byte 3 when `E+8` is zero. |
| `+4` | Word copied from `E+0x8c` at `0x004c9adc`, after possible consumption of bit 2. |
| `+8` | Byte set from the detector's sensor leak-transition path at `0x004c9436`; processing a pending bit 2 also writes 1 here at `0x004c9a62`. The bypass cleanup writes zero. |
| `+12/+16` | For each first-group lane i, `0x004c9afe..0x004c9b12` reads a float from offset `+0x24` of the object at `E+0xe8+4i`, then writes it to `C+12+4i`. Just before that loop, `C+0x10+i` still holds an environment class used to update `E+0x98+i`. With a second lane, its float would occupy `C+16`. Treat these as phase-specific uses, not two independent fields at that offset. The observed capture descriptor has one first-group lane. |

At `0x004c45c8..0x004c45dc`, FIR copies the five words to `F+0x1a8/+0x1ac/+0x1b0/+0x1b4/+0x1b8`. Channel map 1 selects word `F+0x1b4` for `F+0x1a0` (index = map shifted right one). The stage logic can change the copied flag bytes. On the active, unlatched path with a nonzero byte at `F+0x1ab`, the test at `0x004c491e..0x004c492a` uses **bit 0 of C+4** to decide whether to enter the main coefficient working path. This is not sufficient by itself for a filter-bank upload.

For R, at `0x004c067e..0x004c0694` the wrapper requires at least one of the first three words equal to 1, or word `+0x0c` nonzero. It then copies 52 bytes into `0x2031b7a8+0x0c`. The first three words of that envelope are a byte widened from `0x2031a36c`, length 52 and tag 3. The next call passes 268 bytes to `0x0054a780` (diagnostic `app_voice_assist_fir_lms_cp_send_stl_to_bth`). The routine either calls a local forwarding helper or stages the pointer and length for the producer to forward. This establishes an internal handoff, not how the data is used on the phone.

## Flags and conditional detector paths

| Label from diagnostics | Entry | File offset | Caller |
| --- | ---: | ---: | ---: |
| `event_detection_reset` | `0x004c8720` | `0x1eff2c` | `0x0054a234` |
| `event_detection_set_fir_flag` | `0x004c9bc0` | `0x1f13cc` | `0x0054a264` |
| `event_detection_set_anc_on_flag` | `0x004c9c44` | `0x1f1450` | `0x004c097e` |

- **Persistent control and one-shot bit.** The setter at `0x004c9bc0` copies the input mask to `E+0x8c`, retaining old bit 2 when the input does not set it. The consumer at `0x004c9a58..0x004c9a84` sets `C+8`, clears bit 2 in both `E+0x8c` and `R+0x24`, and sets `R+0x0c = 1` and halfword `R+0x16 = 0x1000`. The ANC-on setter writes `E+0x4c`; that byte is an argument to the [near-speech helper](sensor-near-speech-metric.md) at `0x004c932a`.
- **Event status edges.** The outer function compares C byte 3 to the previous byte at `E+0x8b`. When the same nonzero value persists and the incremented equality counter reaches exactly 100, a mask check can set bit 0 of `R+0x24`. With a stable change from nonzero to zero, the second zero can clear that bit: the reset happened on the first zero, and this test uses the old count of zero. Both edits set the same report marker `R+0x0c = 1` and halfword `R+0x16 = 0x1000`. Separately, `0x004c9a0e..0x004c9a32` can set bit 2 of `R+0x24` when the current first environment class is not 3 and is unsigned greater than the saved value at `E+0x98`.
- **Wind-dependent sensor leak check.** For finite values in the wind-enabled branch, `0x004c90d0..0x004c911c` selects internal class 1 only when the wind status is below 2 and its metric is at least 0.75; otherwise class 2. The disabled branch produces class 0. These are decision classes, not the [wind status labels](sensor-wind-event.md). At `0x004c9396..0x004c93ca`, the leak helper is called only with a nonzero enable byte at offset `+0x14` of the per-lane leak object, wind class 1, environment class 2 and near-speech result 0. The environment label table at `0x20306ac0` names class 2 `ENV_NOISE_STATUS_MIDDLE`. This gate and its `LEAK STATUS` diagnostic are separate from the main MCU's [scalar leak measurement](hearing-and-ear-scan.md).

## Reproduce

```sh
python3 analysis/verify_sensor_frame_processing.py unpacked.bin
```

The [checker](../analysis/verify_sensor_frame_processing.py) verifies the digest, diagnostic anchors, window-copy order, selected status branches, and writes from the control and result areas to the FIR and forwarding paths. It does not measure overlap latency, infer microphone identities or show that the device enables these branches.
