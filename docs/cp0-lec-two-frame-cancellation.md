# CP0 voice LEC: two-frame cancellation with retained statistics

English | [Русский](cp0-lec-two-frame-cancellation.ru.md) · [Local reference gate](xip-lec-reference-update-gate.md) · [CP0 cancellation math](cp0-cross-spectrum-cancellation.md) · [Logical signal order](voice-module-registry.md)

The local voice LEC has separate state for the reference level and the cross-spectrum calculation. In the checked finite path a high reference can update power and cross terms without changing the level tracker. A following low reference can change that level tracker without updating either spectrum history. The cancellation kernel still runs and uses the retained statistics. This report joins those branches in a two-frame host fixture; it is not a recording or a measurement on the earbuds.

## Nominal geometry and one estimate output

In the compiled five-input and five-output LEC route, four inputs are working lanes and the last is a separate, logical reference. The constructor at `0x0c106a96..0x0c106aa6` computes four working lanes and one extra output. The smaller of the descriptor's halfword `0xffff` at file offset `0x206e98` and the parent halfword is used as the length at `0x0c106aa4..0x0c106ab0`. The constructor receives the parent advanced by four bytes at `0x0c107a90`, so its `+0x4c` read is outer `+0x50`, not the hop at outer `+0x4c`. For the checked 16 kHz setup it reads 257, from the low halfword of `0x02000101` stored at `0x0c107d10`. Neither a count in an array nor an array size identifies physical microphones.

There is one shared `4N`-byte power array, and four per-lane cross arrays of `8N` bytes each, with requests at `0x0c106ab8` and `0x0c106b12`. That is 9,252 requested array bytes for `N = 257`, excluding alignment and other objects. At `0x0c1069b8` the process first clears the local estimate-pointer table. The one extra output reaches its first entry at `0x0c106a50`. The first processed lane therefore has an estimate destination in this layout, not all four. An estimate is distinct from the chosen per-bin output.

## From the local gate to the two kernels

The checked stock record at file offset `0x00a120` supplies enable 1, two separately stored weights near 0.985, level input −60, level retention near 0.95 and factor 2. The level map gives initial word `0x3a83126e`. For finite input let `R` be the logical reference, `X` one lane, `P` the shared retained power and `C` that lane's retained cross spectrum. The reference RMS accumulates all 257 squared magnitudes in bin order and is normalized separately for the gate. If the level is at least twice the retained tracker, the update branch runs and holds that tracker. Otherwise its two finite tracking branches can change the tracker while leaving the spectral histories unchanged.

When the enable is nonzero, `0x0c106a14` calls the update kernel only when the gate returned nonzero. `0x0c106a2c` calls the cancellation kernel either way. The helpers operate on **R × conj(X)** when forming the cross history, then **R × conj(C / (P + eps))** when predicting a contribution. The signs in those two stages are both needed. `RN` means binary32 rounding; the [arithmetic detail](cp0-cross-spectrum-cancellation.md) pins the fused and separate products.

```c
// Per bin: one shared P update; C and the rest are per lane.
if (reference_gate(R, &level)) {
    P = retain(P, power(R), alpha_power);
    C = retain(C, R * conj(X), alpha_cross);
}
pred = R * conj(C / RN(P + eps));
res = X - pred;
out = power(res) <= power(X) ? res : X;
if (estimate_slot != NULL)
    *estimate_slot = pred;
```

## What the two frames distinguish

The host starts from zero spectral histories; this is a fixture choice, not a claim about a newly allocated device buffer. Interior reference pairs are **(1/16, 1/32)** on the first frame and **(1/256, −1/512)** on the second. Both endpoints have zero imaginary components. The checker constructs four different deterministic lane arrays, then supplies a zero first lane on frame two so the estimate and output are visibly independent. The finite arithmetic model does not preserve the sign of exact zeros.

| Synthetic frame | Normalized reference word | Update flag | Tracker after call | Accepted residual bins by lane |
|---|---|---:|---|---|
| High first reference | `0x3b93a068` | 1 | `0x3a83126e` | 257 / 257 / 257 / 257 |
| Low second reference | `0x3993a068` | 0 | `0x3a7f9723` | 0 / 106 / 106 / 109 |

In frame two the complete shared and per-lane histories have the same words as after frame one. The first lane rejects all 257 residuals and returns zero, yet the separate estimate contains nonzero words. For comparison, forcing an update in the second host frame changes **649 of 2,056** output words, and replacing its retained spectral histories with zeros changes **630 of 2,056**. These controls are synthetic alternatives, not firmware changes. The test checks complete output and estimate hashes, not an acoustic cancellation metric.

## Checked file spans

| Half-open unpacked span | Evidence |
|---|---|
| `[0x0efec8,0x0efecc)` | Word `0x01000081` loaded at `0x0c107d0e` and stored at `0x0c107d10` for the separate 8 kHz geometry. Its low halfword is 129; this is not the replay case. |
| `[0x0efed0,0x0efed4)` | Word `0x02000101` loaded at `0x0c107e90` and stored at `0x0c107d10`. Its low halfword 257 supplies the nominal replay length. |

These two directly read words add **8 data bytes**, not the intervening word. The other witnesses were previously mapped. No code roots are added.

### Reproduce

```sh
python3 -B analysis/verify_cp0_lec_two_frame_cancellation.py unpacked.bin
```
