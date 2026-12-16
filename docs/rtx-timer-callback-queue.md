# RTX timer callbacks: 16 queued jobs, not 16 timers

English | [Русский](rtx-timer-callback-queue.ru.md) · [Thread creation](rtos-threads.md) · [Application timers](xip-app-timer-queue.md)

Stock 1.1.0.90 separates **waiting for a deadline** from **running a callback**. The kernel keeps active timers in a list of relative delays. On expiry it offers an eight-byte pair to a queue called `systimer`. A separate thread named `timer` reads the pair and calls the function with its argument. The queue holds 16 pairs. That number is neither a count of active timers nor the capacity of the application's separate 30-record timer helper.

## Where the 16 slots come from

Kernel startup calls `0x0c1aeddc` from `0x0c1adc7a`. The two thread creation calls pass the attribute pointers at offsets +0x58 and +0x5c of configuration `0x2c24ca14`. The second call requires a nonzero queue count at +0x64. The timer thread entry at `0x0c1ad27c` reads the queue attributes from +0x60 and the count from +0x64, then passes **16, 8, attributes** to the queue creator at `0x0c1ad288`.

The local creation routine `0x0c1ad71c` rounds the payload size up to a multiple of four, adds 12 bytes and multiplies by the count. Here, `16 × (8 + 12) = 320`, matching the queue record exactly. Only 128 of those bytes represent callback and argument pairs. The queue's 52-byte control block is separate. Its storage initializer at `0x0c1af6b4` builds a chain of slots with a 20-byte stride.

| RAM interval, end excluded | Size | What occupies it |
| --- | ---: | --- |
| `[0x20149d2c,0x20149d60)` | 52 | Queue control block |
| `[0x20149d60,0x20149ea0)` | 320 | 16 message slots |
| `[0x20149ea0,0x20149efc)` | 92 | Timer thread control block |
| `[0x20149efc,0x20149f58)` | 92 | Idle thread control block |
| `[0x20149f58,0x2014af58)` | 4096 | Timer stack, priority 40 |
| `[0x2014af58,0x2014b358)` | 1024 | Idle stack, priority 1 |

The six regions touch but do not overlap. These are configured RAM addresses, not extra bytes inside the firmware file or measured maximum stack usage.

## Deadlines and equal times

The state pointer is `0x200ce1dc`. Its +0x44 field heads the timer list. The insertion worker at `0x0c1ad028` compares the remaining delay with the current node's **relative** delay at +0x10. It walks past nodes with delay less than or equal to the remainder, subtracting each delay. The new node receives the final remainder. If there is a following node, that delay is reduced by the inserted amount. Thus an equal deadline goes after existing ties, and later deadlines stay fixed.

The tick worker at `0x0c1ad090` subtracts one from the first delay. It drains subsequent zero-delay nodes without subtracting another tick. A periodic node with type byte 1 is inserted again using the interval at +0x14. For example, take four synthetic insertions in order: A at tick 3, B at 5, C at 3 with period 3, D at 7. The list stores A:3, C:0, B:2, D:2. With successful submissions and no other activity the first nine ticks give:

| Tick | Callback pairs offered, in order |
| ---: | --- |
| 3 | A, C |
| 5 | B |
| 6 | C |
| 7 | D |
| 9 | C |

## Submission versus execution

The producer passes the pair beginning at the timer's +0x18 to the queue call at `0x0c1ad0c8`. The consumer receives into two adjacent words at `0x0c1ad2a6`. It can search the current list for a matching function **and** argument to obtain a name for timing diagnostics. Both a match and an exhausted or empty list reach a callback: `0x0c1ad2d6` or `0x0c1ad310`, respectively. The match is not a requirement for execution. The actual elapsed time between expiry and callback is not measured by this reconstruction.

## Checked file spans

The [checker](../analysis/verify_rtx_timer_callback_queue.py) verifies the instruction paths, all addresses below, the contiguous RAM layout and the synthetic schedule. **172 bytes** are attributed in 14 ranges:

- Literal pools: `[0x195070,0x195074)`, `[0x1950f0,0x1950f4)`, `[0x195354,0x19536c)`, `[0x19584c,0x195854)`, `[0x195990,0x195994)`, `[0x196e0c,0x196e1c)`.
- Three names including their terminators: `[0x1a5a50,0x1a5a59)`, `[0x1aaab0,0x1aaab5)`, `[0x1ad4e0,0x1ad4e6)`.
- Thread and queue selection: `[0x234a6c,0x234a7c)`. Attribute prefixes and addressed queue fields: `[0x234a94,0x234ab0)`, `[0x234ab8,0x234abc)`, `[0x234ac0,0x234ad0)`, `[0x234ad0,0x234aec)`. Other words and gaps are not included.

**Reproduce:** `python3 -B analysis/verify_rtx_timer_callback_queue.py unpacked.bin`. The analysis executes no firmware and makes no live scheduling or latency claim.
