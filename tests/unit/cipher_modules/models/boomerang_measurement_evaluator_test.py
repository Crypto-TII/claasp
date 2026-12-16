"""Public NumPy and CUDA evaluator selection for boomerang measurements."""

import pytest

from claasp.cipher import Cipher
from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import (
    MznHadipourBoomerangModel,
)


def _identity_model(keyed=False):
    names = ["plaintext", "key"] if keyed else ["plaintext"]
    sizes = [8, 8] if keyed else [8]
    cipher = Cipher("identity", "block_cipher" if keyed else "permutation", names, sizes, 8)
    cipher.add_round()
    cipher.add_cipher_output_component(["plaintext"], [list(range(8))], 8)
    return MznHadipourBoomerangModel(cipher, {
        "top_part_number_of_rounds": 0,
        "middle_part_number_of_rounds": 1,
        "bottom_part_number_of_rounds": 0,
    })


def test_numpy_is_default_and_records_key_scope():
    permutation = _identity_model()
    measured = permutation.measure_boomerang_differential(1, 1, 64, seed=3)
    assert measured["evaluator"] == "numpy"
    assert measured["full_quartets"] == 64
    assert measured["nondegenerate_quartets"] == 0
    assert measured["compile_seconds"] == 0
    assert measured["elapsed_seconds"] >= measured["sampling_seconds"]

    cipher = _identity_model(keyed=True)
    uniform = cipher.measure_boomerang_differential(1, 1, 64, seed=3)
    fixed = cipher.measure_boomerang_differential(1, 1, 64, seed=3, fixed_key=0)
    assert uniform["sampling"] == "random_keys_and_plaintexts"
    assert uniform["counter"]["fixed_parameters"] == {}
    assert fixed["sampling"] == "random_plaintexts"
    assert fixed["counter"]["fixed_parameters"] == {"key": "0x0"}
    assert uniform["full_quartets"] == fixed["full_quartets"] == 64


def test_cuda_selection_reuses_counter_and_separates_compilation(monkeypatch):
    from claasp.cipher_modules.models import cuda_boomerang_counter

    created = []

    class FakeCudaCounter:
        width = 8

        def __init__(self, cipher, *, batch_size):
            created.append((cipher.id, batch_size))

        def count(self, delta, nabla, trials, seed, fixed_parameters):
            return {
                "trials": trials, "seed": seed, "full_hits": 3,
                "nondegenerate_hits": 2, "returning_hits": 1,
                "sampling_seconds": 0.5,
                "compiler": {"quartet_compile_seconds": 1.25},
            }

    monkeypatch.setattr(cuda_boomerang_counter, "CudaBoomerangCounter", FakeCudaCounter)
    model = _identity_model()
    first = model.measure_boomerang_differential(1, 1, 8, evaluator="cuda")
    second = model.measure_boomerang_differential(1, 1, 8, evaluator="cuda")

    assert len(created) == 1
    assert first["compile_seconds"] == 1.25
    assert second["compile_seconds"] == 0
    assert first["differential"]["successes"] == 3
    assert first["setup_seconds"] >= 0
    assert first["verification_seconds"] >= 0


def test_numpy_counter_handles_partial_batches_and_nondegenerate_filter():
    model = _identity_model()
    measured = model.measure_boomerang_differential(
        1, 1, 17, seed=4, evaluator="numpy", batch_size=7,
        exclude_returning_quartets=True,
    )

    assert measured["full_quartets"] == 17
    assert measured["nondegenerate_quartets"] == 0
    assert measured["differential"]["successes"] == 0
    assert measured["counter"]["compiler"]["batch_size"] == 7
    assert model.measure_boomerang_differential(1, 1, 5, batch_size=7)["trials"] == 5


def test_numpy_counter_rejects_invalid_arguments():
    from claasp.cipher_modules.models.numpy_boomerang_counter import NumpyBoomerangCounter

    cipher = _identity_model().original_cipher
    with pytest.raises(ValueError, match="batch_size"):
        NumpyBoomerangCounter(cipher, batch_size=0)
    counter = NumpyBoomerangCounter(cipher)
    for delta, nabla, trials, seed, fixed in (
        (0, 1, 8, 0, None),
        (1, 0, 8, 0, None),
        (1, 1, 0, 0, None),
        (1, 1, 8, -1, None),
        (1, 1, 8, 0, {"plaintext": 0}),
    ):
        with pytest.raises(ValueError):
            counter.count(delta, nabla, trials, seed=seed, fixed_parameters=fixed)


def test_measurement_rejects_incompatible_evaluator_options():
    model = _identity_model()
    with pytest.raises(ValueError, match="no fixed_key"):
        model.measure_boomerang_differential(1, 1, 8, fixed_key=0)
    with pytest.raises(ValueError, match="evaluator must be"):
        model.measure_boomerang_differential(1, 1, 8, evaluator="invalid")
    with pytest.raises(ValueError, match="no batch_size option"):
        model.measure_boomerang_differential(1, 1, 8, evaluator="native", batch_size=8)
