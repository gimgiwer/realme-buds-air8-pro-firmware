# Case-to-wear mode transitions

English | [Русский](case-and-wear-transition.ru.md) · [Case debounce](peripherals.md) · [Case event latch](board-power.md) · [Wear classifier](capsensor.md)

In 1.1.0.90 a debounced case-related event can change the **mode of the wear classifier**, not just the application case state. The two values are stored separately and do not use the same numbering. This is a static path through the earbud firmware; high and low below describe the software sample levels, not the physical position of the lid or whether the bud is worn.

See also: [Capsensor calibration arithmetic](capsensor-calibration-arithmetic.md).

See also: [Shared application timer queue](xip-app-timer-queue.md).

## From the local case handler to the wear worker

| Ordinary branch | Effect on application case state | Immediate and delayed wear mode |
| --- | --- | --- |
| High-route event `0x0b`, handler `0x0c080e98` | With the extra guard byte `0x200d2e94` clear and saved state not already 1, `0x0c080eb0..0x0c080eb2` passes 1 to the case setter. | Sets mode 1 and requests a repeat of **1** after 100 units. |
| Low-route event `0x0a`, handler `0x0c080dec` | When saved state is not already 2, `0x0c080df8..0x0c080e02` passes 2 to the case setter. | Sets mode 0 and requests a repeat of **0** after 200 units. |

The setter at `0x0c080d88` writes case state `0x200d2e8c` and uses `0x0c10baa8` to write the separate mode word `0x201029dc`. Both shown branches request retry callback `0x0c07ff45`; its body `0x0c07ff44` writes only a changed numeric mode in 0–2. The timer helper stores the fifth argument with the callback at `0x0c07b786..0x0c07b78e`. Neither request sets a deadline for changing back to an opposite mode.

The same setter requests a separate 15,000-unit callback `0x0c07fe4d`. Its body `0x0c07fe4c` clears the **case** byte only. Neither timer value measures a lid position, contact bounce, or wear delay.

## What the mode changes in the normal wear worker

The sensor thread calls `0x0c10beb4` at `0x0c10b7e6`; the following code still filters zero and unchanged returned candidates. The local mode decision begins at `0x0c10c4b4`, after earlier sample processing. Names in the reconstruction describe only this block.

| State or gate | Evidence |
| --- | --- |
| Arming flag and counter | Byte `0x20102ade`, u16 counter `0x20102adc`; mode 0 with the flag clear increments the counter and compares to signed halfword 30 at file `0x20751c`. At equality or above it clears the counter and sets the flag at `0x0c10c6d0..0x0c10c6ea`. |
| Reference-update gate | Mode 2 requires that same arming flag, resets the u16 counter and increments the separate word at `0x20102914`. It enters the reference-update path at `0x0c10c860` only when the signed incremented word reaches or exceeds the separate limit at file `0x20751e` (also 30). |
| Forced candidate transition | Mode 1 resets a **different** byte at `0x201029c1` and clears the u16 counter. If the stored candidate byte at offset 4 in `0x20102f58` is 23, `0x0c10c6bc..0x0c10c6cc` replaces it with 24 and clears word `0x201029c4`. This branch does not clear the arming flag or consult the separate 12-observation low-sum threshold. |
| Shared per-reference scratch | Outside mode 2, the branch clears two bytes `0x20102abc` and `0x20102ac4` plus the reference-update count, before the mode-specific action or normal continuation. |

## C-like reconstruction

The case snippet omits unrelated application work. The wear snippet ends at the next local branch; `COPY_CANDIDATE` means the existing two-word result is copied to the caller, not that any event was delivered. `as_i32` reinterprets the incremented u32 word for its signed comparison.

```c
// Local portion of the case-state setter, for app state 1 or 2.
void case_transition(unsigned app_state) {
    case_state = app_state;
    unsigned requested = app_state == 1 ? 1 : 0;
    wear_mode = requested;
    request_timer(app_state == 1 ? 100 : 200, repeat_mode, requested);
    request_timer(15000, clear_case_state, 0);
}

void repeat_mode(unsigned requested) {
    if (wear_mode != requested && requested <= 2)
        wear_mode = requested;
}

void clear_case_state(void) {
    case_state = 0;
}

// Local branch within the wear worker, after earlier sample preparation.
enum next_step wear_mode_gate(void) {
    uint32_t mode = wear_mode;
    if (mode == 2) {
        if (armed == 0)
            return COPY_CANDIDATE;
        arm_count = 0;
        ++reference_count;
        return as_i32(reference_count) < reference_limit
            ? COPY_CANDIDATE : UPDATE_REFERENCES;
    }

    if (mode == 0 && armed == 0) {
        ++arm_count;                  // u16, wraps to the low halfword
        if ((int32_t)arm_count >= arm_limit) {
            arm_count = 0;
            armed = 1;
        }
    }

    reference_once_a = 0;
    reference_once_b = 0;
    reference_count = 0;
    if (mode != 1)
        return CONTINUE_CLASSIFIER;

    mode1_aux = 0;
    arm_count = 0;                    // does not clear armed
    if (candidate == 23) {
        candidate = 24;
        candidate_aux = 0;
    }
    return COPY_CANDIDATE;
}
```

## Exact map additions

Six half-open file spans, **68 bytes**, identify consumed literal words only: `0x068de0..0x068dec`, `0x0f4750..0x0f4768`, `0x0f476c..0x0f4770`, `0x0f4778..0x0f477c`, `0x0f47ac..0x0f47b4`, and `0x0f4a68..0x0f4a78`. Neighboring words and padding are not included. The two threshold halfwords were [already mapped](capsensor-state-init.md). The visit counts and timer requests do not establish device elapsed time.

Reproduce with `python3 -B analysis/verify_case_and_wear_transition.py unpacked.bin` (Capstone 5). The [checker](../analysis/verify_case_and_wear_transition.py) verifies the image hash, both nominal case routes and the local classifier branches without executing firmware.
