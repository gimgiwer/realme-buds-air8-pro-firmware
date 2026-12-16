# XIP: AncAssistConfig control words and derived gates

English | [Русский](xip-anc-assist-config-prefix.ru.md) · [Local module registration](assist-registration.md) · [ANC Assist core frames](xip-anc-assist-core.md) · [Initialized configuration](init-peripherals.md)

Static evidence for stock firmware **1.1.0.90**. Here **C** is the shared **0x5ec**-byte configuration at **0x200cbccc** (unpacked file **0x241c50**) and **E** is the separate live context with a copied prefix. A field in C, its copy in E, and the derived work flags are distinct. These are local code paths, not a feature list, an observed capture rate or a claim that a particular configuration ran.

## Setup writes and stored values

The common scan calls the first-table **+0x00** method at **0x0c0f55e6**. Setup writes are not the same as the separate mask values that the caller ORs together. The eight ordinary writers below either read the size-checked configuration getter **0x0c0f70e8** or, in the core case, use the same base after checking the size locally. Only effects inside the inspected prefix are listed.

| Registered module | Shared write inside this prefix | Direct store witness |
|---|---|---|
| **anc** | Writes 1 at **+0x14**, **+0x18**, **+0x28** and clears a separate set of words. | **0x0c0f6f8e**, **0x0c0f6f9e**; the reset stores are separate. |
| **fir_lms** | Writes 1 at **+0x4c**. | **0x0c0f7288** |
| **fir_anc_open_leak** | Writes 1 at **+0x5c**. | **0x0c0f7ae8** |
| **noise_adapt_anc** | Writes 1 at **+0x20**. | **0x0c0f7bb4** |
| **wd** | Writes 1 at **+0x2c**. | **0x0c0f7c10** |
| **kws** | Writes 1 at **+0x40**. | **0x0c0f7d02** |
| **pnc_adapt_anc** | Writes 1 at **+0x30**. | **0x0c0f7d7a** |
| **custom_leak_detect** | Writes 1 at the same **+0x2c** as WD. | **0x0c0f7dc8** |

All **18 words** promoted below are **zero in the stored image**. The zeros in the table are not the result of running the setup callbacks. When the **anc** writer itself runs, its zero stores cover the promoted offsets **+0x1c**, **+0x20**, **+0x24**, **+0x2c**, **+0x30**, **+0x34**, **+0x38**, **+0x3c**, **+0x4c**, **+0x54**, **+0x58** and **+0x6c**. It does not write the promoted **+0x60**, **+0x68** or **+0x70**. The verified writes at **+0x40** and **+0x5c** are recorded as writes only; no ordinary reader was established for them in this pass, so both remain opaque.

## Initial working rate

**0x0c0f7110** returns one when any of **C+0x4c**, **C+0x58**, **C+0x30** or **C+0x68** is **exactly 1**. The first three comparisons return immediately on equality. For the last word, the subtraction and CLZ at **0x0c0f7126..0x0c0f712e** produce one only when the subtraction gives zero. Mere nonzero values are not enough here. The preparation call **0x0c0f582c** then chooses **32,000** if the predicate is true and **16,000** otherwise, storing the initial selection at **0x200ca858** at **0x0c0f5848**. A later branch can overwrite that same word at **0x0c0f5906**. No field in the promoted prefix is itself a sample-rate or frame-length value; the core's local **16,000** and **120** are constructor arguments stored separately in E.

## Live flags and a local estimate

The core constructor copies **0x5ec** bytes of C into E before calling the gate routine **0x0c0e2064**. That routine works on E and uses **nonzero** tests. The copy of **+0x30** has two effects: it forces **E+0x20** to 1 and sets both primary spectral-group flags. It does not write back to C. A second join, nonzero **E+0x2c** together with nonzero **E+0x260**, raises the first three derived flags. This notes the dependency on **+0x260** without assigning its broader meaning or promoting it here.

```text
b(k) = (E[k] != 0)
pnc = b(0x30)
if pnc:
    E[0x20] = 1
join = b(0x2c) and b(0x260)

E[0x700] = pnc or join or any(b(k) for k in [0x14,0x20,0x24,0x28,0x34,0x38,0x54,0x60,0x6c])
E[0x704] = pnc or join or b(0x18) or b(0x34)
E[0x708] = join or b(0x28)
E[0x70c] = b(0x38)
```

The first two flags are read by the core frame at **0x0c0e233a** and **0x0c0e2378** for separate spectral groups. The later per-group processing separately tests **E+0x20** at **0x0c0e23ae** and **E+0x2c** at **0x0c0e23f6**, in addition to the corresponding group counts. These distinct tests are why a shared setup write should not be read as proof of running a particular algorithm.

The local estimate at **0x0c0e2544** adds **4** per nonzero derived flag at **+0x700**, **+0x704** and **+0x708**. It then adds **1** if either **+0x14** or **+0x18** is nonzero; **1** or **3** if **+0x20** is nonzero, according to **+0x24**; **1** for **+0x28**; **4** for **+0x2c**; **52** for **+0x58**; **10** or **29** if **+0x38** is nonzero, according to **+0x3c**; **1** for **+0x6c**; and **6** for **+0x70**. This output is a local additive score, not a count of physical channels, samples or elapsed time. With only the three **anc** setup ones and the other relevant words zero, the four derived flags are **(1,1,1,0)** and the score is **14**. Adding the synthetic PNC flag makes the same four flags but forces the context-local **+0x20**, raising the score to **15**. Neither example asserts a live preset.

The [pending-update path](xip-anc-assist-update-copy.md) at **0x0c0e21d0** also compares old and new values. Changes at **+0x14**, **+0x18** and **+0x1c** cause early copies of **16**, **16** and **80** bytes from **+0x74**, **+0x84** and **+0x94**, respectively. It later copies the entire **0x5ec**-byte configuration and re-derives the working flags at **0x0c0e2280..0x0c0e228e**. The early copies do not by themselves establish field types in those three neighboring blocks, and those blocks are not included below.

## Checked config words

| Config offsets, half-open | Unpacked file offsets, half-open | Bytes | Ordinary evidence |
|---|---|---:|---|
| **[0x14, 0x40)** | **[0x241c64, 0x241c90)** | 44 | **+0x14**, **+0x18**, **+0x20**, **+0x24**, **+0x28**, **+0x2c**, **+0x30**, **+0x34**, **+0x38** feed the gate projection or its override; **+0x1c** is the early-copy comparison; **+0x3c** changes the estimate branch for **+0x38**. |
| **[0x4c, 0x50)** | **[0x241c9c, 0x241ca0)** | 4 | FIR LMS producer and exact-one rate predicate. |
| **[0x54, 0x5c)** | **[0x241ca4, 0x241cac)** | 8 | **+0x54** contributes to the first group; **+0x58** contributes to the exact-one rate predicate and the additive estimate. |
| **[0x60, 0x64)** | **[0x241cb0, 0x241cb4)** | 4 | Nonzero **+0x60** contributes to the first group. |
| **[0x68, 0x74)** | **[0x241cb8, 0x241cc4)** | 12 | **+0x68** participates in the exact-one predicate; **+0x6c** feeds the first group and the estimate; **+0x70** adds to the estimate. |

The checker verifies **72 promoted bytes** inside the previously bounded configuration, not 72 new bytes outside it. The surrounding header and parameter tails retain their previous classification.

```sh
python3 analysis/verify_xip_anc_assist_config_prefix.py unpacked.bin
```
