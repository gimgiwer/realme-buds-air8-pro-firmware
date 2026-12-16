# Sensor AEC: predecessor spectra and weight update order

English | [Русский](sensor-aec-weight-update-order.ru.md) · [Shared AEC core](sensor-aec.md) · [Partition factors](sensor-aec-partition-weights.md) · [Following synthesis](sensor-aec-spectral-synthesis.md)

In the ordinary one-partition, zero-option path in stock **1.1.0.90**, the Sensor echo canceller updates its weights **before** replacing the saved reference and residual spectra. It uses a separately rounded conjugate product, then a scalar multiply over the packed gradient, then an addition to the prior weights. This is local arithmetic, not a reconstruction of actual learned weights or measured cancellation.

## Which spectra are old

Consider consecutive completed visits to the same core, with no reset between them. The current reference transform runs at `0x0054d5be`; the ordinary branch updates reference power, and `0x0054d80c..0x0054d812` selects fresh bin gains when option byte A+5 is zero. At `0x0054d96c` the saved residual at A+0x38 is loaded. It is scaled **in place** by the real bin gains from A+0x48: independently at the two real endpoints and with the same gain for both words of each interior pair. The two paired writes for the first grouped bin are at `0x0054dabc..0x0054dae2`. Thus the residual source is the preceding spectrum, but its gain depends on the current reference power; the whole update is not a function of old spectra alone.

Call `0x0054dbf0` reaches the update at `0x0054c620`. It reads the normalized residual pointer and the **saved reference bank** together at `0x0054c632`, using A+0x38 and A+0x3c. The new reference at A+0x34 is not copied into A+0x3c until `0x0054dcca`, after the update on this one-partition path. The current unrounded residual is transformed into A+0x38 still later at `0x0054df20`, after [synthesis](sensor-aec-spectral-synthesis.md) and subtraction. The first call after initialization need not have an earlier signal block.

## Gradient, scale, add

The update takes its weight destination from A+0x40 and its per-partition scale array from A+0x88 at `0x0054c636/0x0054c638`. It reuses one N-word gradient scratch, passed as the fourth argument at `0x0054dbee`. For each partition it calculates the two real endpoint products and each interior product of the normalized residual with the **conjugated reference**. In the first grouped pair `0x0054c714..0x0054c74c` adds the real products and subtracts the imaginary products in the order shown below. The scalar tail at `0x0054c846..0x0054c880` keeps those signs. For N=512 the layout is DC, 252 grouped interior pairs, 3 tail pairs and Nyquist.

The helper then loads the scale for this partition at `0x0054c976..0x0054c97a` and multiplies all 512 gradient words in 128 groups of four at `0x0054c998..0x0054c9e2`. It writes the resulting increments back to the same scratch. Only then do `0x0054ca2c..0x0054cbe0` and the endpoint join at `0x0054c6a2..0x0054c6c0` add those increments to the previous weight words. The destination advances by N words for the next partition instead of summing partitions into a shared spectrum.

```text
for each partition p:
    for k in (0, N-1):
        gradient[k] = R(E[k] * X[p*N+k])
    for k in 1,3,...,N-3:
        (er, ei) = E[k : k+2]
        (xr, xi) = X[p*N+k : p*N+k+2]
        gradient[k]   = R(R(er*xr) + R(ei*xi))
        gradient[k+1] = R(R(ei*xr) - R(er*xi))
    for k in 0..N-1:
        gradient[k] = R(scale[p] * gradient[k])
    for k in 0..N-1:
        W[p*N+k] = R(W[p*N+k] + gradient[k])
```

Here E is the already normalized prior residual, X is the saved reference bank, W is the weight bank, and R is one binary32 rounding to nearest, ties to even. The pseudocode groups separate endpoints for readability; the hardware evaluates them around the interior loop. None of the written multiplications and additions are fused in this helper.

## Synthetic checks

Use the binary32 scale `0x3f4ccccd`, the documented one-partition initial value of about 0.8. For the grouped fixture, E=(1,1), X=(2²⁴,1) and old W=(1,0). For the tail fixture, E=(2,3), X=(4,5) and old W=(1,−2). These inputs are post-normalization scratch examples, not measured audio or a claim that the actual FIR learned those values.

| Fixture | Raw gradient (real, imaginary) | Scaled increment | Stored weight |
| --- | --- | --- | --- |
| First interior bin | `0x4b800000`, `0x4b7fffff` | `0x4b4ccccd`, `0x4b4ccccc` | `0x4b4cccce`, `0x4b4ccccc` |
| Last interior bin | `0x41b80000`, `0x40000000` | `0x41933333`, `0x3fcccccd` | `0x419b3333`, `0xbecccccc` |

If each real product of the first example were multiplied by the scale **before** forming the sum, the final real word would be `0x4b4ccccf`, one binary32 step higher. The [verifier](../analysis/verify_sensor_aec_weight_update_order.py) checks that example, both real endpoints and the exact code against the pinned image. This pass adds no byte spans or entry roots; no firmware ran.
