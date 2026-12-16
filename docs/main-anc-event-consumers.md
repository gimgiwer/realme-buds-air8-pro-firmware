# Main MCU: noise counter and wind-assist result consumer

English | [Русский](main-anc-event-consumers.ru.md) · [Sensor wind detector](sensor-wind-event.md) · [Leakage and ear scan](hearing-and-ear-scan.md)

Two ordinary ANC-assist callbacks look up the local record named `anc` and load its result pointer from offset +4. The offsets below belong to that MCU result. They do not identify fields of a `sensor_hub` detector object or a device-facing ANC mode.

See also: [PNC and custom leak calculations](xip-pnc-custom-leak-assist.md).

See also: [Noise configuration and result fields](xip-noise-assist-setup.md).

## Noise threshold and counter

The `noise_adapt_anc` callback at `0x0c0f7b4c` checks the **32-bit word** at result offset +0x84. A zero word skips the test and leaves the count unchanged. With a nonzero word, it reads the binary32 value at +0x88, multiplies by 100.0f, converts to a signed integer toward zero, and compares that integer with 149. The old description omitted the conversion.

A score greater than 149 increments the stored count at `0x200f6cb0`. A post-increment count greater than 9 goes to the same zeroing block as a score of 149 or lower. Starting at zero, the tenth qualifying result resets the count. Skipped calls do not interrupt it, but a tested score of 149 or lower does. Both nominal exits return zero; the threshold path does not call an ANC setter or post a request.

For example, 1.495 gives an integer score of 149 and clears the count even though its scaled float is above 149. A metric of 1.5 gives an integer score of 150; it takes a count of 8 to 9, or a count of 9 back to zero. These examples apply to finite input with representable scaled integers.

## Wind byte and local disable request

The `wd` callback at `0x0c0f7c28` checks an **unsigned byte** at +0xa4. Equality to 1 invokes `0x0c0f63ac` with the slot handle that registration saved to `0x200f6cb4`. Other byte values return without calling that helper. The helper posts a seven-word local mailbox record with opcode 0, the slot at message offset +8, and a zero direction at +12. The ANC-assist worker handles opcode 0 and clears the handle's bit from the local mask at `0x200e7174` when the direction is zero. It skips work if the mask is unchanged. This requests disabling the registered assist slot, not directly setting a particular ANC mode.

## C-like reconstruction

```c
// Nominal result with a valid registered ANC record.
if (res->word_at_84 != 0) {
    int score = trunc_s32(100.0f * res->float_at_88);
    if (score <= 149) {
        noise_count = 0;
    } else {
        ++noise_count;
        if (noise_count > 9)
            noise_count = 0;
    }
}

// Separate wd callback and its local mailbox consumer.
if (res->byte_at_a4 == 1)
    post_assist_mail(0, 0, wd_slot, 0, 0, 0, 0);

// Opcode 0 and zero direction, for a valid registered slot.
uint32_t next_mask = current_mask & ~(UINT32_C(1) << message->slot);
if (next_mask != current_mask)
    apply_local_assist_mask(next_mask);
```

The two callback entry points test the loaded result pointer before accessing the fields. The pseudocode models the normal non-null result; it leaves out the diagnostics and the worker's other mailbox cases.

## Machine witnesses

| Addresses | What they establish |
| --- | --- |
| `0x0c0f7b4e..0x0c0f7b76` | `anc` lookup, nonzero word gate, binary32 scaling, integer conversion and signed comparison. |
| `0x0c0f7b78..0x0c0f7b8c` | Increment and store; the greater-than-nine branch only resets the count. Both nominal exits return zero. |
| `0x0c0f7c2a..0x0c0f7c44`, `0x0c0f7c64..0x0c0f7c7c` | Byte-equality gate and the slot captured by wind-assist registration. |
| `0x0c0f63ac..0x0c0f63c4`, `0x0c0f5790..0x0c0f57c8` | Local message construction and mailbox handoff. |
| `0x0c0f5eb6`, `0x0c0f5eda..0x0c0f5eee`, `0x0c0f5fa8..0x0c0f5fac`, `0x0c0f5f86` | Opcode-zero dispatch, zero-direction mask clear, unchanged-mask check and changed-mask store. |

## Local literals

| Half-open unpacked range | What it stores |
| --- | --- |
| `[0x0de03c, 0x0de044)` | ANC-assist worker mailbox and enable-mask pointers. |
| `[0x0dfb98, 0x0dfba4)` | Noise callback's `anc` name pointer, 100.0f factor and count pointer. |
| `[0x0dfbe0, 0x0dfbec)` | Noise registration's callback record pointer, name pointer and destination for its slot handle. |
| `[0x0dfc54, 0x0dfc5c)` | Wind callback's `anc` name pointer and slot-handle pointer. |
| `[0x0dfc88, 0x0dfc94)` | Wind registration's callback record pointer, name pointer and destination for its slot handle. |

The five ranges add 52 typed bytes. The walker starts both callbacks from the second pointers of the pairs at file offsets `0x241c48` and `0x24223c`. Registration at `0x0c0f61fa..0x0c0f61fe` stores those pointers by slot. Field `+0x1c`, called at `0x0c0f64ea..0x0c0f64ec`, holds `0x0c0f7b4d` and `0x0c0f7c29` respectively. The two null-result branches stop at calls to the [terminal diagnostic](ram1-utilities.md) at `0x0c0f7b92` and `0x0c0f7c50`. Reproduce with `python3 -B analysis/verify_main_anc_event_consumers.py unpacked.bin` (Capstone 5). The verifier only reads the pinned image.
