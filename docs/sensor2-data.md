# Sensor segment 2: RTOS objects, clock requests, and diagnostics

[Русский](sensor2-data.ru.md)

Static analysis of unpacked 1.1.0.90. This adds 18 disjoint data
annotations totaling 2,100 bytes, not a classification of all of
segment 2. File ranges are half-open. Segment 2 maps
`0x1e0ca0` to sensor VA `0x20300140`. See [FFT and diagnostic
tables](sensor-tables.md) for the adjacent known data.

See also: [Sensor hub DSP tables and consumers](sensor2-dsp-tables.md).

## Bridge RTOS objects

During ordinary bridge initialization, the path at `0x0054607c`
loads the records below. The objects are separate from the
[bridge's message records](sensor-results.md) and from the
[MCPP service thread](sensor0-code.md).

| File range | Sensor VA | Stored record and consumer |
|---|---|---|
| `[0x1e4100, 0x1e4168)` | `0x203035a0` | Four aligned names for the two threads, mutex and mailbox; the descriptors below point to them |
| `[0x1e4168, 0x1e4178)` | `0x20303608` | TX mutex: name pointer, attribute word 11, and two zero words; read at `0x00546102` |
| `[0x1e4178, 0x1e41b4)` | `0x20303618` | Compound mailbox descriptor: three-word header followed by two 24-byte attribute blocks; read at `0x00546120` |
| `[0x1e41b4, 0x1e41dc)` | `0x20303654` | Bridge RX thread: entry `0x00545790`, stack `0x203090b8`/4,096 bytes, priority value 40; read at `0x0054610c` |
| `[0x1e41dc, 0x1e4204)` | `0x2030367c` | Bridge TX thread: entry `0x00545694`, stack `0x2030a0b8`/3,072 bytes, priority value 40; read at `0x00546116` |
| `[0x1e4204, 0x1e4224)` | `0x203036a4` | Two 16-byte all-zero attribute records referenced separately at `0x0054608c` and `0x00546080`; the latter points to `0x203036b4` |

The thread descriptors contain Thumb pointers and their creator strips
off the entry word before forwarding the attributes
(`0x0054fe4c`). The stack numbers describe declared storage, not
high-water marks or proof of a running thread. The two semaphore
creation calls use
different descriptor addresses; the constructor `0x0054fedc`
supplies maximum count 65,535 and the caller supplies initial count
0. Zero stored attributes do not mean zero semaphore capacity.

The compound mailbox's first two words are **8 and 8**, followed by
pointer `0x203090a8`. At `0x0054ff1c`–`0x0054ff2a` its
creator passes count 8, block size 8, and attrs at record+0xc to
the backing pool constructor. At `0x0054ff32`–`0x0054ff38` it
passes count 8, **item size 4**, and attrs at record+0x24 to
the second constructor. The two handles are stored separately via
`0x0054ff30` and `0x0054ff3e`; the mailbox allocation helper at
`0x0054ff5c` uses the first, while the put helper at `0x0054ff74`
uses the second and passes an address of a word. This is a pool of
records paired with a queue of their pointers, not eight 8-byte
objects lining the pointer queue.

## Nominal clock arbitration

The ordinary request aggregator `0x00546184` admits a subset of
owners to a special branch; other owners tail-call the generic clock
helper. This branch bounds the requested level to 0–7. Its lookup
tries immediate owner **17**, then six stored IDs
**15, 18, 22, 28, 29, 40** at `0x20303724`
(file `[0x1e4284, 0x1e429c)`). The stored 40 is not admitted
by the preceding gate on this path. The equivalent 17 stored just
before the array is not used by this lookup; that word is excluded
from the annotation.

Requests occupy five-bit slots, with a separate active-bit mask.
Level zero clears both that owner's slot and its active bit.
At `0x0054623c`–`0x00546274` the loop sums the weights of active
owners across seven positions. The eight weights at `0x20303700`
(file `[0x1e4260, 0x1e4280)`) are
**[0, 0, 0, 26, 52, 78, 104, 208]**. The second loop
`0x0054627a`–`0x0054629a` uses the same physical weights as
adjacent thresholds: the previous value must be **strictly below**
the sum, with the next **at least** the sum. The stored preceding
word at the literal base is not a threshold: when the loop counter
is zero the code tests the sum directly and skips the load. The
result selects the following call to the clock helper
`0x00542c44` with owner `0x18`:

| Summed weights | Selected code |
|---|---:|
| 0 | 0 |
| 1–26 | 3 |
| 27–52 | 4 |
| 53–78 | 5 |
| 79–104 | 6 |
| 105–208 | 7 |
| >208 | Logs a warning and requests 7 |

The weight values and code choices are nominal software parameters,
not measured clock speeds or evidence that all requests are made on
this device. The two QoS format strings are in
`[0x1e4224, 0x1e4260)`, referenced at `0x005461c6` and
`0x005462ec`.

The three per-owner clock message formats at
`[0x1e3050, 0x1e3084)` are loaded at `0x00542d78`,
`0x00542d84`, `0x00542dac`. The report prints nonzero
stored requests and then the top-owner field. The independent CPU
usage format is at `[0x1e3a30, 0x1e3a70)`.
At `0x00556af8`–`0x00556afe` it reports busy as
100 minus the sum of the three sleep-accounting values, along with
a separate frequency value. This is reporting arithmetic, not
an observed CPU load.

## Trace and timer records

- The trace-client record at `0x20303980`
  (`[0x1e44e0, 0x1e44f0)`) is passed from `0x00546dcc`
  to the initializer at `0x005470d8`. It holds one prefix
  pointer and three odd Thumb callback pointers. The initializer
  copies the prefix into its own storage and stores the three
  callbacks. The prefix is `SENS/` at `0x20303990`
  (`[0x1e44f0, 0x1e44f8)`).
- Timer descriptor `0x203039e4`
  (`[0x1e4544, 0x1e4558)`) holds Thumb callback
  `0x00546e11`, the name `sensor_hub_ping_mcu_timer`, and
  three zero words. The creation call at `0x00546e5a` passes
  type 1; the path at `0x00546e3e` loads start value 10,000
  before `0x00546e42`. Those are static API parameters,
  not a measured interval.

## Diagnostic pools

These intervals consist of NUL-terminated format strings with zero
alignment, not code or a set of input definitions. Each included
string start has a verified code reference.

| File range | Strings | Referenced by |
|---|---:|---|
| `[0x1e2f98, 0x1e3008)` | 2 | Ordinary C heap bookkeeping: `0x00542836` and `0x00542852` |
| `[0x1e3718, 0x1e37ec)` | 6 | Internal channel open/receive logging; examples `0x00544934` and `0x00544b9c` |
| `[0x1e460c, 0x1e480c)` | 10 | Hardware timer lifecycle diagnostics; examples `0x005472ec`, `0x005473f0`, `0x00547600` |
| `[0x1e4bc0, 0x1e4e78)` | 24 | Capture and playback service logging; examples `0x00547cd6`, `0x00548146`, `0x00548390` |

For capture-open logging, the formatter reads sample rate from input
record+8, bytes per sample from +0xc, algorithm frame length from
+0x14, input channel count from +0x18, and channel map from +0x24.
These are the words supplied to the diagnostics, not fixed input
samples, active hardware configuration, or physical microphone labels.

```sh
python3 analysis/verify_sensor2_data.py unpacked.bin
```

The checker reads bytes and disassembles anchor instructions, without
executing or changing the image.
