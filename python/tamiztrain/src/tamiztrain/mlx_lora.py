"""mlx_lm.lora with a chunkwise linear attention for Qwen3.5.

mlx-lm trains the gated delta recurrence of Qwen3.5 one token at a time and
keeps the state of every token for the backward pass, several MB per token and
layer. Prompts of a few thousand tokens do not fit in memory that way.

Here the recurrence is solved for a chunk of tokens at once. With the state S,
each token does

    S = g S;  d = beta (v - S k);  S = S + d k^T;  y = S q

Inside a chunk the d of all tokens are the solution of a unit lower triangular
system built from the products k_t . k_j, so a chunk needs matrix products only
and keeps no state per token. The result is the same up to rounding; the tests
compare values and gradients with the loop of mlx-lm.

Run it with the interpreter of an environment that has mlx-lm:

    python mlx_lora.py -c configs/tamiz1-2b.yaml
"""

from __future__ import annotations

import mlx.core as mx
from mlx_lm.models import gated_delta

CHUNK = 64  # a power of two

loop_ops = gated_delta.gated_delta_ops


def _unit_lower_inverse(a: mx.array) -> mx.array:
    """Inverse of unit lower triangular matrices, by halves."""
    n = a.shape[-1]
    if n == 1:
        return mx.ones_like(a)
    h = n // 2
    # Both diagonal blocks go through the recursion as one batch.
    top, low = _unit_lower_inverse(mx.stack([a[..., :h, :h], a[..., h:, h:]]))
    corner = -(low @ (a[..., h:, :h] @ top))
    return mx.concatenate(
        [
            mx.concatenate([top, mx.zeros_like(corner)], axis=-1),
            mx.concatenate([corner, low], axis=-1),
        ],
        axis=-2,
    )


def _chunk(q, k, v, g, beta, state):
    """One chunk. q, k: [B, H, C, Dk]; v: [B, H, C, Dv]; g, beta: [B, H, C]."""
    c = q.shape[2]
    log_decay = mx.cumsum(mx.log(mx.maximum(g, 1e-30)), axis=-1)
    since_start = mx.exp(log_decay)[..., None]
    # decay[t, j]: product of the gates after token j up to token t, for j <= t.
    lower = mx.tril(mx.ones((c, c), dtype=mx.bool_))
    gap = mx.where(lower, log_decay[..., :, None] - log_decay[..., None, :], 0.0)
    decay = mx.where(lower, mx.exp(gap), 0.0)

    state_t = state.swapaxes(-1, -2)
    kt = k.swapaxes(-1, -2)
    beta = beta[..., None]
    rhs = beta * (v - since_start * (k @ state_t))
    system = mx.eye(c) + beta * mx.tril(decay * (k @ kt), -1)
    d = _unit_lower_inverse(system) @ rhs

    y = since_start * (q @ state_t) + (decay * (q @ kt)) @ d
    left = decay[..., -1, :, None]
    state = since_start[..., -1:, :] * state + (left * d).swapaxes(-1, -2) @ k
    return y, state


def chunked_ops(q, k, v, g, beta, state=None, mask=None):
    """Drop-in replacement of gated_delta_ops for scalar gates without a mask."""
    if mask is not None or g.ndim != 3:
        return loop_ops(q, k, v, g, beta, state, mask)
    b, t, hk, dk = q.shape
    hv, dv = v.shape[-2:]
    dtype = q.dtype
    if state is None:
        state = mx.zeros((b, hv, dv, dk), dtype=mx.float32)
    if hv != hk:
        q = mx.repeat(q, hv // hk, -2)
        k = mx.repeat(k, hv // hk, -2)

    # Padding tokens with k = beta = 0 and g = 1 leave the state as it is.
    pad = -t % CHUNK
    n = (t + pad) // CHUNK

    def chunks(x, fill=0.0):
        width = [(0, 0), (0, pad)] + [(0, 0)] * (x.ndim - 2)
        x = mx.pad(x.astype(mx.float32), width, constant_values=fill)
        return mx.split(x.swapaxes(1, 2), n, axis=2)

    ys = []
    parts = (chunks(q), chunks(k), chunks(v), chunks(g, 1.0), chunks(beta))
    for part in zip(*parts, strict=True):
        y, state = _chunk(*part, state)
        ys.append(y)
    y = mx.concatenate(ys, axis=2)[:, :, :t].swapaxes(1, 2)
    return y.astype(dtype), state


def install() -> None:
    gated_delta.gated_delta_ops = chunked_ops


if __name__ == "__main__":
    from mlx_lm.lora import main

    install()
    # mlx-lm compiles the training step again for every new sequence length,
    # which takes about a minute with a graph of this size.
    mx.disable_compile()
    main()
