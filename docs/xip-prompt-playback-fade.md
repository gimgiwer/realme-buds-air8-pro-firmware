# Local prompt gain targets and PCM smoothing

English | [Русский](xip-prompt-playback-fade.ru.md) · [Local prompt sample worker](xip-prompt-sample-worker.md) · [Prompt volume index and setup](xip-prompt-playback-config.md)

The local prompt callback in 1.1.0.90 requests multipliers **0.5** and **1.0** for playback stream 3. These are inputs to a conditional gain-target update. Neither value is an instantaneous PCM multiplier or a measured volume change. The local volume-index selection is a separate step.

See also: [PCM gain curves and timing](xip-pcm-gain-curves.md).

## Request order

At `0x0c1aab86`, callback `0x0c1aab68` issues `(stream=3, direction=0, gate=0, multiplier=0.5f)` before clearing the output buffer. The same callback can also request 1.0 at `0x0c1aadba`. This happens only when the saved scratch pointer is null and byte `0x2013c57e` is 2. That branch stores 3 in the byte before the second call and returns zero. Thus both requests can occur in one invocation; their difference does not establish a ramp between audible clips.

The shared setter `0x0c1a3f58` returns immediately for nonzero gate. Direction 0 uses a 48-byte record with stream stride 96 at `0x201364b4`; stream 3 selects `0x201365d4`. The float store at `0x0c1a3f92` writes +`0x0c` even when +`0x18` is zero or +`0x1a` is nonzero. When +`0x18` is nonzero and +`0x1a` is zero, the product of the request and +`0x08` is capped by +`0x10` and passed with the handle at +`0x14`. At `0x0c0e0c4c`, the target setter accepts handles 1–20 and finite gains in [0, 1]; for an allocated slot it writes +`0x1c` of the 104-byte record starting at `0x200de27c + 104 * (handle - 1)`. Its return code is not propagated through the prompt callback.

The separate auxiliary path at `0x0c1a413c` sets +`0x1a` and requests target zero with handle +`0x20` at `0x0c1a417e`. This is not the handle used by the nominal multiplier calls.

## C-like reconstruction

The pseudocode describes finite arithmetic and omits the lock calls and invalid-handle exits. The consumer example covers mode 0, a nonnegative representable step setup and input samples whose scaled values fit signed 32 bits. `low_i32` means the low 32 bits reinterpreted as signed. The sample cast truncates toward zero.

```c
// At the prompt callback, unconditionally before its output clear:
set_multiplier(3, 0, 0, 0.5f);
// Later, only on the null-scratch, phase-two route:
phase = 3;
set_multiplier(3, 0, 0, 1.0f);

// Record logic for the checked direction-zero, gate-zero calls.
R = records + 96 * stream;
R.multiplier = requested;
if (R.enabled && !R.aux_active) {
    float x = R.base_gain * requested;
    set_target(R.primary_handle, x > R.cap ? R.cap : x);
}

// The shared processor, on a valid handle and at finite in-range gains.
if (requested_target != active_target || requested_time != active_time) {
    active_target = requested_target;
    active_time = requested_time;
    start_gain = current_gain;
    step = 0;
    steps = (int32_t)((float)low_i32(active_time * rate_arg) / 1000.0f + 0.5f);
}
// Reconstructed mode 0; other modes are not expanded here.
if (steps == 0 || step >= steps) {
    current_gain = active_target;
} else {
    current_gain = fmaf((float)step / (float)steps,
                        active_target - start_gain, start_gain);
    ++step;
}
// For each sample of the checked 32-bit storage path at that step:
out = (int32_t)((float)in * current_gain);
```

The ordinary stream-processing wrapper at `0x0c1a407c` reads the same +`0x14` handle. It can dispatch to `0x0c0e0d38` for the checked interleaved path or `0x0c0e0f2c` for the pointer-array path. At `0x0c0e0d6e..0x0c0e0d98`, the interleaved processor latches changed target or timing fields. The initializer at `0x0c0e0934` saves the current gain and computes the step count. The mode table at `0x0c0e09be` routes selector 0 to `0x0c0e0a32`, which uses a fused multiply-add with start gain and advances the step counter. Selectors 0–2 copy the active target when the step limit is reached or zero. The 24- and 32-bit selector paths share the signed 32-bit sample multiplication at `0x0c0e0df2..0x0c0e0e02` and `0x0c0e0e40..0x0c0e0e50`.

For the checked interleaved path, `0x0c0e0dc0..0x0c0e0dc4` divides the signed-word slot count (bytes shifted right by two) by the configured lane count. The calls at `0x0c0e0dd8` and `0x0c0e0e22` advance gain before the inner loop over the group; `0x0c0e0e0e` and `0x0c0e0e5c` advance the outer group index. One gain therefore serves a complete group, not a separate step for each lane. The unsigned branch at `0x0c0e09b6` excludes modes above 4 before the TBB at `0x0c0e09ba`. Its five targets are `0x0c0e0a32`, `0x0c0e0a5a`, `0x0c0e0aa2`, `0x0c0e0ade` and `0x0c0e09ce` in selector order.

For example, base gain 0.8 and cap 0.6 yield targets 0.4 and 0.6 for the two requests. In a separate mode-0 model with start 0.5, target 1 and four steps, the gains are 0.5, 0.625, 0.75, 0.875, then 1. The binary trace does not show which gains, timing or mode were active on a given device, which samples were audible, or whether the ordinary processor ran after either request.

## Checked file spans

| Half-open unpacked range | Content and use |
| --- | --- |
| `0x192dd4..0x192dd8` | Callback phase-byte pointer. |
| `0x18c03c..0x18c040` | Main stream gain-record bank pointer. |
| `0x0c8c94..0x0c8c98` | Shared gain-processor slot bank pointer. |
| `0x0c8998..0x0c899c` | Binary32 1,000 used in step-count setup. |
| `0x0c89be..0x0c89c3` | Five unsigned offsets in the gain mode jump table. |

Run `python3 -B analysis/verify_xip_prompt_playback_fade.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_xip_prompt_playback_fade.py) checks the pinned digest, static branches, data spans and numerical examples without running firmware.
