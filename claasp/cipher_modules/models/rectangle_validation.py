"""Count right rectangle quartets from independently sampled plaintext pairs."""

import time
from operator import index

import numpy as np

from claasp.cipher_modules.models.candidate_validation import (
    _boomerang_characteristic_constraints,
    _boomerang_measurement,
    _as_int,
    _compiled_component_evaluator,
    _data_input,
    _endpoints,
    _fixed_key_evaluate,
    _matches_boomerang_characteristic,
)
from claasp.name_mappings import INPUT_KEY


def measure_rectangle(cipher, alpha, beta, trials, *, key=None, seed=None,
                      trail=None, exclude_returning_quartets=False):
    """Sample independent plaintext pairs and check a right quartet.

    The four inputs are ``x``, ``x xor alpha``, ``y``, ``y xor alpha``.
    The two crossed ciphertext differences must both equal ``beta``.
    Retained trail conditions, when supplied, are checked on all four paths.
    A zero-hit sample retains its one-sided 95% upper bound.
    """
    started = time.perf_counter()
    data = _data_input(cipher)
    if any(name not in (data, INPUT_KEY) for name in cipher.inputs):
        raise NotImplementedError("Only one data input and an optional key are supported")
    width = cipher.inputs_bit_size[cipher.inputs.index(data)]
    if width != cipher.output_bit_size:
        raise ValueError("Rectangle measurement requires equal data and output widths")
    alpha, beta = int(alpha), int(beta)
    if not 0 < alpha < 1 << width or not 0 < beta < 1 << width:
        raise ValueError("Rectangle differences must be positive and fit the data width")
    try:
        trials = index(trials)
    except TypeError as exc:
        raise ValueError("trials must be a positive integer") from exc
    if trials <= 0:
        raise ValueError("trials must be a positive integer")
    if seed is not None:
        seed = index(seed)
    keyed = INPUT_KEY in cipher.inputs
    if keyed != (key is not None):
        raise ValueError("Supply one fixed key for a keyed cipher, and none for a permutation")
    if keyed:
        key = int(key)
        key_width = cipher.inputs_bit_size[cipher.inputs.index(INPUT_KEY)]
        if not 0 <= key < 1 << key_width:
            raise ValueError("Key does not fit the cipher key width")
    if trail is not None:
        if trail.get("model_type") != "boomerang":
            raise ValueError("Expected a solved boomerang/rectangle trail")
        _, trail_alpha, _, trail_beta = _endpoints(cipher, trail, "boomerang_scalar", {})
        if (_as_int(trail_alpha), _as_int(trail_beta)) != (alpha, beta):
            raise ValueError("Trail endpoints differ from the requested rectangle")
        constraints = _boomerang_characteristic_constraints(cipher, trail)
        evaluate = _compiled_component_evaluator(cipher)
    else:
        constraints = evaluate = None
    rng = np.random.default_rng(seed)
    differential_hits = trail_hits = 0
    for _ in range(trials):
        x, y = (
            int.from_bytes(rng.bytes((width + 7) // 8), "big") & ((1 << width) - 1)
            for _ in range(2)
        )
        if exclude_returning_quartets and y in (x, x ^ alpha):
            continue
        states = (x, x ^ alpha, y, y ^ alpha)
        if evaluate is None:
            outputs = [_fixed_key_evaluate(cipher, state, key) for state in states]
        else:
            executions = [evaluate([key if name == INPUT_KEY else state
                                    for name in cipher.inputs]) for state in states]
            outputs = [output for output, _ in executions]
        if outputs[0] ^ outputs[2] != beta or outputs[1] ^ outputs[3] != beta:
            continue
        differential_hits += 1
        if evaluate is not None and _matches_boomerang_characteristic(
                [trace for _, trace in executions], constraints):
            trail_hits += 1
    result = {
        "event": "independent_pair_rectangle", "input_pair_difference": alpha,
        "output_cross_pair_difference": beta, "trials": trials,
        "sampling": "independent_uniform_plaintext_pairs", "fixed_key": key,
        "seed": seed, "exclude_returning_quartets": exclude_returning_quartets,
        "differential": _boomerang_measurement(differential_hits, trials, False),
        "elapsed_seconds": time.perf_counter() - started,
    }
    if trail is not None:
        result["trail"] = _boomerang_measurement(trail_hits, trials, False)
    return result
