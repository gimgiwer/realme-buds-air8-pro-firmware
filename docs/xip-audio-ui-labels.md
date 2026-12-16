# Local audio labels and playback volume setup

English | [Русский](xip-audio-ui-labels.ru.md) · [Playback gain](audio-gain.md) · [Spatial PCM](spatial-audio.md) · [Prompt gain targets](xip-prompt-playback-fade.md)

Ten local audio names in the previously unclassified XIP data range have exact PC-relative references. Four nearby sound labels point to the constant-return leaves already described in the spatial overview. Neither group is a list of playable prompts, supported UI options, or features observed on a device.

## Audio name references

Each name is a NUL-terminated string in the unpacked image. The selected instruction loads the data-view pointer through a literal word. Alignment bytes between strings are excluded.

| File start | Exact string | Selected literal load |
| --- | --- | --- |
| `0x1a0c28` | `audio_process_vol_start_impl` | `0x0c1a37e6` |
| `0x1a0c48` | `audio_process_close` | `0x0c1a3ba6` |
| `0x1a0c5c` | `audio_eq_set_cfg_full` | `0x0c1a39c8` |
| `0x1a0c74` | `audio_process_iir_eq_mix` | `0x0c1a38aa` |
| `0x1a0c90` | `audio_process_run` | `0x002c452a` (RAM2 instruction alias) |
| `0x1a0ca4` | `load_audio_cfg_from_audio_section` | `0x0c1a3c4e` |
| `0x1a0cc8` | `af_stream_sw_gain_init` | `0x0c1a3ca6` |
| `0x1a0ce0` | `af_stream_setup_internal` | `0x0c1a4d36` |
| `0x1a0cfc` | `af_stream_update_dma_buffer` | `0x0c1a46fe` |
| `0x1a0d18` | `af_dma_irq_handler` | `0x0c1a4808` |

## Four sound labels and their local leaves

The four consecutive records at file `0x204ee8..0x204f28` each contain two matching pointers to the name and a final odd Thumb pointer. The last column gives the even entry address. Each leaf executes only `movs r0, #1` and `bx lr`, with no store or call. This confirms the associations of the names to the known inert leaves. It does not interpret the middle record word or establish how a caller uses the return value.

| File start | Sound label | Code entry |
| --- | --- | --- |
| `0x1a14ec` | `SPATIALON` | `0x0c0edc98` |
| `0x1a14f8` | `SPATIALOFF` | `0x0c0edc9c` |
| `0x1a1504` | `LOWEQON` | `0x0c0edca0` |
| `0x1a150c` | `LOWEQOFF` | `0x0c0edca4` |
The four verified entry points add 16 Thumb candidate bytes to the walker. Those bytes are separate from the record and string data below.

## Local volume starter

The direct tail call at `0x0c12cfb4` enters a local wrapper at `0x0c1a3830`. It reads the first byte of its record. Only zero calls the starter at `0x0c1a3710` with the float at +`0x04` and duration word at +`0x08`. The wrapper returns zero on either ordinary return path. It does not propagate the starter's `-1` for a nearly unchanged request.

The starter compares the request in [0, 1] and tests nonzero duration. For finite inputs, it rejects a difference strictly smaller than about 0.000001 from the **last requested** gain at `0x200ce11c`; equality at either signed threshold reaches setup. The accepted path computes **direction and step limit from the working gain** at `0x200ce114`, not the last request. The integer rate comes from `0x200ce118`; the multiply-high and shift at `0x0c1a3762..0x0c1a3768` implement division by 1,000 before multiplication by the duration word. The count, index and signed step go to `0x20135964`, `0x20135960` and `0x20135968`. This is a separate setup from the per-stream PCM gain curves.

The following ordinary finite model assumes a positive, representable interval and float-to-integer result. The duration diagnostic identifies the input unit as milliseconds. Setup alone does not measure a fade duration or prove how often it is used.

```c
int start_volume(float requested, uint32_t duration) {
    if (requested < 0.0f || requested > 1.0f || duration == 0)
        invalid_argument_path();
    if (fabsf(requested - last_requested) < 1.0e-6f)
        return -1;

    uint32_t interval = duration * (rate / 1000u);
    float d = requested - working_gain;
    step_limit = (uint32_t)((float)interval * fabsf(d));
    step_index = 0;
    last_requested = requested;
    step = (working_gain < requested ? 1.0f : -1.0f) / (float)interval;
    return 0;
}
```

For rate 44,100 and duration 50, interval is 2,200. With working gain 0.5 and new target 0.75, the count is 550 and the step is about +0.000454545, provided the last-request guard accepts the change. Invalid finite input reaches the diagnostic path. The call at `0x0c1a37f8` uses veneer `0x0c1b60c0` to `0x002b4a48`; its non-returning end was established by the [bounded RAM2 utility analysis](ram2-utilities.md). This is not a new walk root for the volume routine.

The separate gain-bank initializer `0x0c1a3c74` constructs up to five 96-byte records starting at `0x201364b4`. It writes unity to offsets +`0x08`, +`0x0c` and +`0x10` before storing the helper result at +`0x2c`. If that result is nonzero, it writes unity also at +`0x38`, +`0x3c` and +`0x40` and continues to the next record. A zero result branches out of the loop before writing those three fields. This is initialization, not evidence that every stream is enabled.

## Byte evidence

The 14 strings, including their NULs, and four fixed records add 345 documented bytes. The pointer loads, gain setup and eight 16-bit leaf instructions are evidence only; their locations are not counted as new typed data. Run `python3 -B analysis/verify_xip_audio_ui_labels.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_audio_ui_labels.py) reads the pinned image and checks the references, branches and a synthetic ramp calculation without executing firmware.
