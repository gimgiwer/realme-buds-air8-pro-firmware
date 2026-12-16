# XIP: ANC Assist core setup, startup and spectral frame

English | [Русский](xip-anc-assist-core.ru.md) · [Local rate dispatch](xip-assist-rate-dispatch.md) · [Configuration records](init-peripherals.md) · [Stored half-windows](ram2-tail.md#six-consumed-half-window-arrays)

Static analysis of stock firmware **1.1.0.90**. Code uses the XIP view at **0x0c018000** and the stated RAM2/upper-SRAM views. File intervals are half-open in the unpacked image. This is the local **anc** module, not a description of all ANC modes, a hardware measurement or a claim that the module ran.

See also: [Partial updates before the full configuration copy](xip-anc-assist-update-copy.md).

## Methods and ordinary setup

The previously mapped pair at **0x240818** joins first table **0x2c21d89c** and second table **0x2c21d87c**. In the **anc** registration at **0x0c0f7198**, the object record gets the configuration pointer **0x200cbccc** and the result pointer **0x200f0f4c**. The first table's **+0x00** method **0x0c0f6f60** checks the compiled **0x5ec**-byte configuration length, initializes configuration fields and returns **7** as this module's contribution to the local selection mask. In particular it writes **1** to configuration offsets **+0x14**, **+0x18** and **+0x28** and **0** to **+0x20** and **+0x2c**. The common reader at **0x0c0f55e2** uses the method's result in a bitwise OR, not as a slot number.

| Second-table member | Stored target, without Thumb bit | Ordinary role evidenced here |
|---|---|---|
| **+0x00** | **0x0c0f6e84** | Context setup, reached by the reader at **0x0c0f5caa**. |
| **+0x08** | **0x0c0f6dec** | Reset of an existing context; reader/call at **0x0c0f5ea6** / **0x0c0f5eaa**. |
| **+0x10** | **0x0c0f6dd4** | Returns **16,000**, the exact local dispatcher comparison. |
| **+0x1c** | **0x0c0f6ff0** | Ordinary frame callback, independently reached via the 16,000 table lookup. |

Setup and the frame callback both exit early for local mode-byte values **2, 3 or 7**. In the ordinary setup branch the constructor call at **0x0c0f6ece** → **0x0c1b49c4** receives **16,000** and frame count **120**. It stores the frame count at context **+0x5f4**, chooses transform length **256** at **+0x608** and stores **129** output bins at **+0x60c**. The constructor copies the local configuration into the context and initializes the startup counter at **+0x644** to zero. The separate reset also writes zero there at **0x0c0e211c**. These local count/rate arguments do not show that a real stream starts or runs at a fixed cadence.

## Startup copies before spectral processing

The frame callback forwards the ordinary grouped descriptor to **0x0c0e22d0** at **0x0c0f7032**. The core records the first two group counts at context **+0x7d8** and **+0x7d9**, and checks the incoming word count against the configured frame count. A pending configuration pointer at **+0x5ec** is consumed and cleared before the startup test. On an ordinary return, the core copies **224 bytes** from **context+0x7d8**, and the caller copies those **224 bytes** to its local result record. This copies a state record, not 224 bytes of PCM.

The test at **0x0c0e230a..0x0c0e232c** branches on the **old** counter. Old values **0 through 66** advance by one and take the result-copy path. Old value **67** writes **0xffff** but still takes that same copy path. Only an old value of **0xffff** reaches the gated spectral call sites. With unbroken ordinary matching frames following a zero initialization, that is **68 copies before frame 69 is first eligible** for spectral work. A reset restarts the count; this is neither an audio latency measurement nor a claim that every eligible group is processed.

```text
if context.startup_count != 65535:
    old = context.startup_count
    context.startup_count = old + 1 if old <= 66 else 65535
    copy_result(224)
    return
process_each_enabled_spectral_group()
copy_result(224)
```

## Window, history and 129 powers

After startup, the core checks distinct context flags at **+0x700** and **+0x704** before the spectral work for the first and second groups. Each group also needs a nonzero lane count. The calls at **0x0c0e2370** and **0x0c0e23a6** use different history/scratch fields and enter the same worker **0x0c0e1e54**. For the ordinary **256 / 120** layout it prepares **136** saved words followed by **120** new words, and replaces the saved history with the last **136** assembled words **before windowing**. Thus, for a synthetic ramp of word values **0..255** in the assembled frame, the next history holds **120..255** unchanged by the spectral window.

The constructor reaches the RAM2 window selector through **0x0c1b6450** and takes the **256 / 120** branch at **0x002c2dee**, which sets shift **0** and returns the already mapped half-window at **0x200c49a4**. At **0x0c1b4b58..0x0c1b4b90**, conversion uses signed halfwords and scales each by **2⁻¹⁵ / sqrt(2^shift)**. Here that is simply **q/32768**. This row starts with zero through index **16**, reaches **495** at index **17**, and plateaus at **32767** from index **120** through the center. The worker applies coefficients to the two endpoints of the half-window and mirrors the interior coefficients onto the far side of the frame. This is not the symmetric Hann window documented for the separate ear-scan path.

The packed real transform call at **0x0c0e1f90** reaches the existing FFT veneer **0x0c1b5600**. The worker keeps the DC word first, moves the second packed word to the last position and keeps the intervening pairs in order. It squares the DC and Nyquist words separately and writes **Re² + Im²** for each of the **127** interior bins (one rounded product followed by a fused multiply-add). A synthetic packed example with DC **2**, first pair **(3, 4)** and Nyquist **7** therefore gives **4**, **25** and **49** for the three corresponding powers. There is no square-root conversion to amplitudes in this worker.

## Checked file spans

| Unpacked file span | Bytes | Witness |
|---|---:|---|
| **[0x0ca1c0, 0x0ca1c4)** | 4 | Binary32 zero copied during context reset. |
| **[0x0deef4, 0x0deefc)** | 8 | Setup workspace-state pointers. |
| **[0x0def00, 0x0def10)** | 16 | Constructor/configuration operands and live context pointer. |
| **[0x0defac, 0x0defb0)** | 4 | Configuration pointer used by the first-table callback. |
| **[0x0df0bc, 0x0df0c4)** | 8 | Live context and local result-record pointers for the frame. |
| **[0x0df1c4, 0x0df1dc)** | 24 | Six consumed registration literals. |
| **[0x19cd28, 0x19cd2c)** | 4 | Binary32 **2⁻¹⁵** used in window initialization. |
| **[0x19e45c, 0x19e460)** | 4 | Odd target of the RAM2 window-selector veneer. |
| **[0x20587c, 0x205880)**, **[0x205884, 0x205888)**, **[0x20588c, 0x205890)**, **[0x205898, 0x2058a0)** | 20 | Five directly read method words; no intervening slots included. |

The checker verifies **92 new bytes**. The already mapped registration pair, configuration block and RAM2 window are verified as linkage witnesses, not counted again. This report does not reconstruct unrelated paths through the module or run its firmware.

```sh
python3 analysis/verify_xip_anc_assist_core.py unpacked.bin
```
