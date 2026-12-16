# CP0 beamformer: two complex weights and the bin output

English | [Русский](cp0-beamformer-complex-output.ru.md) · [Cross-statistics and determinant floor](cp0-voice-filter-literals.md) · [Phase vector](cp0-beamformer-phase-vector.md)

When the stock **1.1.0.90** slot-0 beamformer takes its calculation branch, it uses the result of its per-bin determinant test to construct two complex weights. A second, real denominator then normalizes the weights before combining the two input bins. This describes the local finite calculation, not physical channels, a direction or a measured acoustic response.

See also: [CP0 beamformer output replacement and suffixes](cp0-beamformer-output-routing.md).

## Operands and the two denominators

The call `0x002057c8` → `0x00205444` passes the first complex input array **X** in r1, second **Y** in r2, and destination in r3. At `0x00205574..0x00205598` the worker reads the corresponding real and imaginary words (`Xr,Xi`, `Yr,Yi`), the phase pair **(a,b)** from context +`0x08`, and four state words `P1,P2,Cr,Ci` from context +`0x04`. Here **b** is the stored imaginary component, already negative sine when produced by the [phase initializer](cp0-beamformer-phase-vector.md); the output stage does not negate it again. The weights use the effective state after the already documented update and optional normalization outside the configured bin interval.

The first reciprocal **t** is calculated at `0x002054d8` from the determinant below. The second reciprocal **k**, at `0x00205526`, instead depends on the real projection of the two weights against the phase pair and an added epsilon. Neither is used as a substitute for the other. `b32` is a binary32-rounded operation and `FMA32` rounds one multiply-plus-add once. `floor_det` is the exact word `0x26901d7d`; `eps` is `0x0da24260`. Both were already mapped.

```text
cross_power = FMA32(Cr,Cr,b32(Ci*Ci))
det = b32(b32(P1*P2) - cross_power)
t = b32(1.0 / max(det,floor_det))

J = -b32(t*Ci); R = -b32(t*Cr); U = b32(t*P1)
w1i = FMA32(U,b,-J)
w1r = FMA32(U,a,R)
w0r = FMA32(t,P2,FMA32(R,a,-b32(J*b)))
w0i = b32(FMA32(b,R,b32(J*a)) + (+0))

proj = FMA32(w1r,a,b32(b*w1i))
k = b32(1.0 / b32(b32(proj+w0r) + eps))
(w0r,w0i,w1r,w1i) = b32_each(k * (w0r,w0i,w1r,w1i))
```

In particular, the `VFNMS` at `0x002054f2` computes **U×b − J**, not **J − U×b**. The second denominator adds the real part `w0r`; it does not add `w0i`. The zero added to that imaginary part is the explicit binary32 zero already in the literal pool, not the epsilon used for the real denominator.

## Complex products and output order

The bin calculation is `X × conj(w0) + Y × conj(w1)`, but the two complex contributions are rounded separately before their sum. For one local contribution:

```text
re(x,w) = FMA32(xr,wr,b32(xi*wi))
im(x,w) = FMA32(xi,wr,-b32(xr*wi))

out.re = b32(re(X,w0) + re(Y,w1))
out.im = b32(im(X,w0) + im(Y,w1))
```

The real and imaginary words are stored in that order at `0x00205566` and `0x0020556a`. Input, phase and output pointers advance one eight-byte pair, while the independent statistics pointer advances one 16-byte row. The slots are local arrays, not physical microphone identities.

For a finite synthetic check use **P1=P2=2, C=(0,−1), (a,b)=(1,0), X=(1,0.5), Y=(0.25,−1)** at the effective-state point. The first denominator is 3, the second is **`0x3faaaaab`** (approximately 4/3), and the rounded weights are **w0=(0.5,+0.25)** and **w1=(0.5,−0.25)**. The output is **(1,−0.4375)**, words **`0x3f800000`**, **`0xbee00000`**. A separate host fixture with a nonzero phase imaginary component checks the phase product and the sign of `VFNMS`; neither fixture represents a stock audio measurement.

| Stock witness | Local evidence |
| --- | --- |
| `0x002054ac..0x002054d8` | Rounded determinant components, explicit floor, first reciprocal. |
| `0x002054e2..0x0020553a` | Weight sign and FMA order, independent real-normalization denominator. |
| `0x0020553e..0x0020556a` | Two rounded complex contributions and real/imaginary stores. |
| `0x00205574..0x00205598`, `0x002057c0..0x002057c8` | Per-bin operands and local call-argument binding. |

All literals and instructions here were previously mapped; there are no new data or code ranges. The [read-only checker](../analysis/verify_cp0_beamformer_complex_output.py) pins the stock image and witnesses the finite operations.

```sh
python3 analysis/verify_cp0_beamformer_complex_output.py unpacked.bin
```
