"""Compare the migrated NumPy evaluator against scalar SPECK execution."""

import numpy as np

from claasp.analysis.boomerang_quartets import measure_boomerang
from claasp.primitives import Speck
from claasp.transformations import invert_primitive


def test_seeded_numpy_quartet_counts_match_scalar():
    alpha, beta, key = 0x400, 0x2000, 0x1918111009080100
    rounds, seed, trials = 3, 6, 128
    cipher = Speck(number_of_rounds=rounds)
    inverse = invert_primitive(cipher).primitive
    full = nondegenerate = 0
    for value in np.random.default_rng(seed).integers(0, 1 << 32, trials, dtype=np.uint32):
        x = int(value)
        y = x ^ alpha
        a, b = (cipher.evaluate(state, key) for state in (x, y))
        assert isinstance(a, int)
        assert isinstance(b, int)
        p, q = (inverse.evaluate(state ^ beta, key) for state in (a, b))
        assert isinstance(p, int)
        assert isinstance(q, int)
        hit = p ^ q == alpha
        full += hit
        nondegenerate += hit and p not in (x, y)
    result = measure_boomerang(
        cipher, alpha, beta, trials=trials, seed=seed, fixed_parameters={"key": key}
    )
    assert (result["full_hits"], result["nondegenerate_hits"]) == (full, nondegenerate)


def test_rectangle_endpoint_count_distinguishes_retained_trail_event():
    from claasp.analysis.boomerang_quartets import measure_rectangle
    from claasp.primitives import Identity

    primitive = Identity(3)
    source = next(iter(primitive.graph.input_arrays.values()))[:]
    parameters = dict(trials=100, seed=11)
    match = measure_rectangle(primitive, 1, 2, retained=(("upper", source, 0, 6),), **parameters)
    miss = measure_rectangle(primitive, 1, 2, retained=(("upper", source, 0, 7),), **parameters)
    assert match["hits"] == miss["hits"]
    assert match["hits"] > 0
    assert match["trail_hits"] == match["hits"]
    assert miss["trail_hits"] == 0
