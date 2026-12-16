# FFT and diagnostic tables in sensor segment 2

[Русский](sensor-tables.ru.md)

Static analysis of the unpacked 1.1.0.90 image. All file ranges below are
half-open: the end byte is excluded. This pass identifies ordinary DSP and
diagnostic data, not live audio settings or the execution frequency of a path.
The range `[0x1e0ca0, 0x1e53ac)` is only partly classified here. The
sensor segment 2 load base is `0x20300140` at file offset `0x1e0ca0`.

See also: [Sensor library dispatch](sensor0-code.md).

See also: [Sensor segment 2 data](sensor2-data.md).

See also: [Small sensor-hub records](sensor-small-records.md).

## FFT descriptors, permutation, and coefficients

The real-FFT initializer at `0x00541094` selects sizes 128, 256, and 512.
The three constructors below initialize a half-size complex transform. Each
copies the descriptor's coefficient pointer (+4), permutation pointer (+8),
and halfword permutation count (+0xc). It writes the real transform size at
+0x10 and the real split/merge table pointer at +0x14.

| Real length | Constructor | Complex length | Static descriptor at sensor VA (file range) | Permutation entries |
|---:|---|---:|---|---:|
| 128 | `0x00540134` | 64 | `0x2030077c` (`[0x1e12dc, 0x1e12ec)`) | 56 |
| 256 | `0x005400c4` | 128 | `0x2030075c` (`[0x1e12bc, 0x1e12cc)`) | 208 |
| 512 | `0x005400fc` | 256 | `0x2030076c` (`[0x1e12cc, 0x1e12dc)`) | 440 |

These are **16-byte descriptors** stored in complex-length order 128, 256,
64. Their first halfwords contain the complex lengths. The file range
`[0x1e12bc, 0x1e12ec)` includes all three.

| File range | Sensor VA | Format | Meaning |
|---|---|---|---|
| `[0x1e0d3c, 0x1e0edc)` | `0x203001dc` | 208 × u16 | Complex 128: 104 position swaps |
| `[0x1e0edc, 0x1e124c)` | `0x2030037c` | 440 × u16 | Complex 256: 220 position swaps |
| `[0x1e124c, 0x1e12bc)` | `0x203006ec` | 56 × u16 | Complex 64: 28 position swaps |
| `[0x1e12ec, 0x1e16ec)` | `0x2030078c` | 128 × binary32 pair | Complex 128: cosine, sine |
| `[0x1e16ec, 0x1e1eec)` | `0x20300b8c` | 256 × binary32 pair | Complex 256: cosine, sine |
| `[0x1e1eec, 0x1e20ec)` | `0x2030138c` | 64 × binary32 pair | Complex 64: cosine, sine |
| `[0x1e20ec, 0x1e22ec)` | `0x2030158c` | 64 × binary32 pair | Real 128: sine, cosine |
| `[0x1e22ec, 0x1e26ec)` | `0x2030178c` | 128 × binary32 pair | Real 256: sine, cosine |
| `[0x1e26ec, 0x1e2eec)` | `0x20301b8c` | 256 × binary32 pair | Real 512: sine, cosine |

- **Permutation:** The receiver loads the count and pointer at
  `0x00540ff2`–`0x00540ff4`. Its loop at
  `0x00540ffe`–`0x00541038` loads two u16 byte offsets, divides
  each by 4 and swaps two consecutive 32-bit words at the resulting word
  positions. All offsets are multiples of 8. This is equivalent to
  swapping complex samples at offset/8; the counts are **entries**, not
  swap counts. Applying each saved sequence of swaps to sequential IDs
  matches mixed-radix digit reversal, not reversal of all individual
  bits. For output index `i`, the source index is
  `64*(i & ((1<<k)-1)) + 8*((i>>k)&7) + (i>>(k+3))`, with
  `k=0,1,2` for complex lengths 64, 128, and 256, respectively.
- **Coefficients:** Every complex pair matches
  `(cos(2πi/N), sin(2πi/N))`, `0 ≤ i < N`, and every real pair
  matches `(sin(2πi/N), cos(2πi/N))`, `0 ≤ i < N/2`. Here N is
  the corresponding complex or real length; all stored components
  differ from the formula by less than `3e-8`. The real transform's
  forward split stage reads the +0x14 pointer at `0x00540e8e`; its
  paired floating-point reads are at `0x00540ec0` and `0x00540ec4`.
  The other direction reads the same pointer at `0x00540f38`.
- **Call path:** The wrapper initializes its instance at
  `0x0054f3ce` and the forward path calls the real transform at
  `0x0054f43c`. This does not imply that every 256-point sensor
  transform uses these tables. See [sensor frame
  processing](sensor-frame-processing.md) for a separate event-detector
  path with its own call anchors.

## Diagnostic data and route record

| File range | Sensor VA | Format and consumer |
|---|---|---|
| `[0x1e37ec, 0x1e3978)` | `0x20302c8c` | 46 NUL-terminated trace module names, each followed by alignment to 4 bytes; includes `NONE`, `RT_OS`, `PLAYER`, `QC_LOG` |
| `[0x1e3978, 0x1e3a30)` | `0x20302e18` | 46 × u32 pointers to those names; lookup `0x00544e68` accepts unsigned IDs 0–45, indexes by ID × 4, and returns zero otherwise |
| `[0x1e4e78, 0x1e51ec)` | `0x20304318` | 30 NUL-terminated MCPP diagnostic names with zero alignment, not an array of callbacks |
| `[0x1e5214, 0x1e521a)` | `0x203046b4` | MCPP route record prefix: selector byte 3; 16-bit commands 0x17 and 0x18 at +2 and +4 |
| `[0x1e521c, 0x1e53ac)` | `0x203046bc` | 12 NUL-terminated FIR-LMS DSP labels and format strings with zero alignment |

The trace formatter calls the indexed name lookup at `0x0054317e`.
Trace names label messages; their presence does not prove that the namesake
modules run on this core. For MCPP examples, `0x005488d4` reads
`mcpp_srv_playback_algo_ctl`, `0x00548850` reads
`mcpp_srv_capture_algo_ctl`, and `0x00547b54` reads
`mcpp_capture_ctl_cmd_send_handler_done`. Each passes the name to the
logger. The route record is different from the nearby strings:
`0x00548b12` loads its address and `0x005479b2` reads the no-response
command at +4, as traced in [sensor result
handoff](sensor-results.md).

In the last range, `0x00548c76` / `0x00548c7e` load the
`algo_process_voice_assist_fir_lms_open` name and a format for
sample rate, frame length, microphone count, and mode. The close, config,
control and process paths reference their labels at `0x00548c2e`,
`0x00548d0c`, `0x00548c0a`, and `0x00548bde`.
These strings prove what gets formatted, not the values seen on a device.

Reproduce the table checks (reads only):

```sh
python3 analysis/verify_sensor_tables.py path/to/unpacked.bin
```
