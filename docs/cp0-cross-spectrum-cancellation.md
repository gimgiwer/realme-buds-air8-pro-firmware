# CP0 cross-spectrum cancellation in the LEC voice path

English | [Русский](cp0-cross-spectrum-cancellation.ru.md) · [LEC parameters](ram1-voice-dsp.md) · [CP0 FFT](cp0-audio-transform.md) · [Firmware map](firmware-map.md)

Static evidence for stock firmware **1.1.0.90**. Instructions use the slot-0 CP or Main XIP execution view. The symbols R (reference) and X (input lane) describe roles in this calculation, not physical sources. No firmware or hardware was run.

See also: [Voice echo cancellation: reference level and update decision](xip-lec-reference-update-gate.md).

See also: [CP0 echo cancellation: reusing the previous estimates](cp0-lec-two-frame-cancellation.md).

## Registration, state and call order

The LEC descriptor (module `0x020000`) at unpacked offset `0x206e90` points to method table `0x2c21ecb4`. Its three words are the constructor `0x0c106a79`, process callback `0x0c106995` and parameter setter `0x0c106925`, all with the Thumb bit set. The constructor loads and installs this table at `0x0c106af8..0x0c106afc`. It reserves one power array of N floats and an array of N complex pairs per input lane, as shown by `0x0c106ab4..0x0c106ac2` and `0x0c106b0c..0x0c106b1a`. N is the smaller of the two supplied lengths selected at `0x0c106aa4..0x0c106ab0`. The number of input lanes is the input count minus one; the separate reference occupies the intervening descriptor. The helpers' local layout lists up to six per-lane entries. That is not a physical microphone count.

Two independent smoothing weights are stored at state offsets `0x0c` and `0x10`. The constructor installs the same stored binary32 value of about **0.98** in both; the separate [stock parameter record](ram1-voice-dsp.md) supplies **0.985** in both fields and the setter stores them separately. No assumption is made that either constructor data or preset values persist for a whole call.

The Main XIP process path at `0x0c106994` skips both CP workers when the enable word at state offset 8 is zero. Otherwise it calls the decision helper at `0x0c1069ec` and stores the returned byte at `0x0c1069f6`. A nonzero result triggers the first worker via `0x0c106a14` → `0x0c1b64c0` → `0x00202b00`. The second worker follows even if the update was skipped, via `0x0c106a2c` → `0x0c1b6360` → `0x00202d64`. Thus cancellation can use retained statistics rather than this invocation's input statistics. The decision helper's full policy is not needed to establish that order.

## Power and cross-spectrum updates

At `0x00202b78..0x00202b9a`, the first worker updates one shared reference power per bin before checking the lane count. Each lane then updates a distinct complex cross-spectrum pair for the same bin, beginning at `0x00202ba2`. The sign matters: the observation is **R × conjugate(X)**, not **X × conjugate(R)** when pairs are written as real followed by imaginary. The two histories have separate old-state weights a and b. For finite inputs the first complex lane's operation order is:

```c
float freshP = fmaf(R.re, R.re, f32(R.im * R.im));
float freshR = fmaf(R.re, X.re, f32(R.im * X.im));
float freshI = fmaf(-R.re, X.im, f32(R.im * X.re));
P = fmaf(P, a, f32(freshP * f32(1.0f - a)));
C.re = fmaf(C.re, b, f32(freshR * f32(1.0f - b)));
C.im = fmaf(C.im, b, f32(freshI * f32(1.0f - b)));
```

Here `f32` marks a separately rounded binary32 operation. `P` is shared across input lanes, whereas `C` belongs to one lane. In the first worker (`0x00202d5e..0x00202d60`) a nonpositive bin count exits without sampling or updating either array. In the ordinary positive bin case, the power update is available even if no lane-pair update is requested.

## Predicted component, residual and acceptance

The second worker exits without writing output if the lane count or bin count is nonpositive. Otherwise it reads the stored shared `P` value, adds the fixed binary32 epsilon **0x24e69595** (approximately **1.0×10⁻¹⁶**), divides each component of `C` by that same denominator and predicts a complex component using **R × conjugate(C / (P + ε))**. It subtracts this estimate from X. For finite values it writes the residual only if its separately computed squared magnitude is **less than or equal to** that of X; otherwise it writes X. Equality is accepted even when the residual is a different pair. In the optional-output path the estimate is written regardless of this acceptance check.

```c
float d = f32(P + eps);
float hr = f32(C.re / d);
float hi = f32(C.im / d);
Pair predicted = {
    fmaf(hr, R.re, f32(hi * R.im)),
    fmaf(hr, R.im, -f32(hi * R.re))
};
Pair residual = {f32(X.re - predicted.re), f32(X.im - predicted.im)};
float base_power = fmaf(X.re, X.re, f32(X.im * X.im));
float res_power = fmaf(residual.re, residual.re, f32(residual.im * residual.im));
out = res_power <= base_power ? residual : X;
if (optional_estimate)
    *optional_estimate = predicted;
```

The path with a non-null estimate buffer uses `0x00202e60..0x00202ee2`; the other runs `0x00202ef2..0x00202f68`. The respective branches compare magnitudes in opposite orders, but implement the same result for finite values. Both return through `0x00202eea`. These are local spectral-bin choices, not a bypass of an entire frame or evidence of any measured suppression.

With synthetic R=(2,1), X=(3,−4), a=0.5, b=0.25, old P=3 and old C=(2,−1), the update gives P=4 and C=(2,8). The prediction is **(3,−3.5)** and the accepted residual **(0,−0.5)**. With the same R and P but stored C=(16,0), X=(1,0) keeps **(1,0)** while the optional path still writes prediction **(8,4)**. With R=(1,0), P=1, C=(2,0), X=(1,0), equal power accepts **(−1,0)**. These are arithmetic checks using artificial values, not results from an earbud.

## Literal and registration evidence

| Half-open unpacked range | Interpretation |
|---|---|
| `[0x020148,0x02014c)` | Shared normalization epsilon, loaded at `0x00202e32`. |
| `[0x0eeb28,0x0eeb2c)` | Initial common smoothing weight `0x3f7ae148` loaded at `0x0c106ad2`. |
| `[0x0eeb34,0x0eeb38)` | Constructor's method-table pointer. |
| `[0x19e36c,0x19e370)` | Cancellation entry `0x00202d65`, loaded at `0x0c1b6362` and branched to at `0x0c1b6368`. |
| `[0x19e4cc,0x19e4d0)` | Update entry `0x00202b01`, loaded at `0x0c1b64c2` and branched to at `0x0c1b64c8`. |
| `[0x206cb4,0x206cc0)` | Exactly the three LEC method words; no neighboring callbacks. |
| `[0x206e90,0x206e98)` | LEC method-table pointer and module ID. |

The checker covers these **40 bytes** plus call, branch, floating-point, and store witnesses. It does not execute the workers. No diagnostic call is added as a non-returning stop.

```sh
python3 analysis/verify_cp0_cross_spectrum_cancellation.py unpacked.bin
```
