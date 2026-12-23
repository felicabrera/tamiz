"""The chunkwise recurrence gives the values and gradients of the mlx-lm loop.

Skipped where mlx-lm is not installed: it is not a dependency of the workspace.
"""

import pytest

mx = pytest.importorskip("mlx.core")
pytest.importorskip("mlx_lm")

from tamiztrain import mlx_lora  # noqa: E402

DK, DV, HK = 32, 16, 2


def unit(x):
    return x / mx.linalg.norm(x, axis=-1, keepdims=True)


def close(a, b, tol=1e-4):
    return float(mx.linalg.norm((a - b).flatten())) <= tol * (
        1e-6 + float(mx.linalg.norm(a.flatten()))
    )


@pytest.fixture(autouse=True)
def cpu():
    # GPU matrix products round to about 1e-3 on recent Apple chips.
    before = mx.default_device()
    mx.set_default_device(mx.cpu)
    mx.random.seed(0)
    yield
    mx.set_default_device(before)


@pytest.mark.parametrize("length", [1, 63, 64, 65, 150])
@pytest.mark.parametrize("heads", [HK, 2 * HK])
@pytest.mark.parametrize("repeated", [False, True])
def test_matches_the_loop(length, heads, repeated):
    b = 2
    k = mx.random.normal((b, length, HK, DK))
    if repeated:  # nearly the same token over and over
        k = k[:, :1] + 1e-3 * k
    x = [
        unit(mx.random.normal((b, length, HK, DK))),
        unit(k),
        mx.random.normal((b, length, heads, DV)),
        mx.sigmoid(mx.random.normal((b, length, heads)) + 3),
        mx.sigmoid(mx.random.normal((b, length, heads)) + 3),
        mx.random.normal((b, heads, DV, DK)),
    ]
    wy, ws = mx.random.normal((b, length, heads, DV)), mx.random.normal((b, heads, DV, DK))

    def grads(f):
        def loss(*a):
            y, s = f(*a)
            return (y * wy).sum() + (s * ws).sum()

        return mx.grad(loss, argnums=tuple(range(6)))(*x)

    for want, got in zip(mlx_lora.loop_ops(*x), mlx_lora.chunked_ops(*x), strict=True):
        assert close(want, got)
    for want, got in zip(grads(mlx_lora.loop_ops), grads(mlx_lora.chunked_ops), strict=True):
        assert close(want, got)


def test_install_replaces_the_loop(monkeypatch):
    monkeypatch.setattr(mlx_lora.gated_delta, "gated_delta_ops", mlx_lora.loop_ops)
    mlx_lora.install()
    assert mlx_lora.gated_delta.gated_delta_ops is mlx_lora.chunked_ops
