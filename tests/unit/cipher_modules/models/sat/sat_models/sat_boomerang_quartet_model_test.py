"""Independent small-domain checks for four-execution boomerang counting."""

import sys
from queue import Empty
from types import ModuleType

import pytest

from claasp.cipher import Cipher
from claasp.cipher_modules.models.candidate_validation import validate_boomerang_trail
from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import (
    MznHadipourBoomerangModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_boomerang_quartet_model import (
    SatBoomerangQuartetModel,
)
import claasp.cipher_modules.models.sat.sat_models.sat_boomerang_quartet_model as sat_module


def _sbox_example():
    cipher = Cipher("two_sboxes", "permutation", ["plaintext"], [4], 4)
    table = [12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2]
    cipher.add_round()
    first = cipher.add_sbox_component(["plaintext"], [list(range(4))], 4, table)
    cipher.add_round_output_component([first.id], [list(range(4))], 4)
    cipher.add_round()
    second = cipher.add_sbox_component([first.id], [list(range(4))], 4, table)
    cipher.add_cipher_output_component([second.id], [list(range(4))], 4)
    trail = {"model_type": "boomerang", "components_values": {
        "upper_plaintext": {"value": "0x1"},
        "upper_sbox_0_0": {"value": "0x7"},
        "upper_intermediate_output_0_1": {"value": "0x7"},
        "lower_intermediate_output_0_1": {"value": "0x7"},
        "lower_sbox_1_0": {"value": "0x1"},
        "lower_cipher_output_1_1": {"value": "0x1"},
    }}
    return cipher, trail


def test_four_execution_count_matches_exhaustive_trail():
    pytest.importorskip("pyapproxmc")
    cipher, trail = _sbox_example()
    exact = validate_boomerang_trail(cipher, trail, "exhaustive")
    result = SatBoomerangQuartetModel(cipher).count(trail)

    assert exact["trail"]["successes"] == result["approximate_count"] == 2
    assert result["probability"] == 2 / 16
    assert result["probability_interval_at_confidence"][0] <= 2 / 16
    assert result["probability_interval_at_confidence"][1] >= 2 / 16


def test_partially_retained_middle_difference_matches_exhaustive_trail():
    pytest.importorskip("pyapproxmc")
    cipher = Cipher("identity", "permutation", ["plaintext"], [4], 4)
    cipher.add_round()
    middle = cipher.add_round_output_component(["plaintext"], [list(range(4))], 4)
    output = cipher.add_cipher_output_component([middle.id], [list(range(4))], 4)
    trail = {"model_type": "boomerang", "components_values": {
        "upper_plaintext": {"value": "0x1"},
        f"lower_{middle.id}": {"value": "0x0", "retained_bit_positions": [0, 1, 2]},
        f"lower_{output.id}": {"value": "0x1"},
    }}

    exact = validate_boomerang_trail(cipher, trail, "exhaustive")
    counted = SatBoomerangQuartetModel(cipher).count(trail)

    assert exact["trail"]["successes"] == counted["approximate_count"] == 16


def test_sat_build_constrains_only_retained_middle_bits():
    cipher = Cipher("identity", "permutation", ["plaintext"], [4], 4)
    cipher.add_round()
    middle = cipher.add_round_output_component(["plaintext"], [list(range(4))], 4)
    output = cipher.add_cipher_output_component([middle.id], [list(range(4))], 4)
    trail = {"model_type": "boomerang", "components_values": {
        "upper_plaintext": {"value": "0x1"},
        f"lower_{middle.id}": {"value": "0x8", "retained_bit_positions": [1, 2, 3]},
        f"lower_{output.id}": {"value": "0x1"},
    }}

    clauses, projection, denominator_bits = SatBoomerangQuartetModel(cipher).build(trail)
    middle_pairs = [
        clause for clause in clauses
        if f"quartet_0_{middle.id}_" in clause and f"quartet_2_{middle.id}_" in clause
    ]

    assert len(middle_pairs) == 6
    assert all(f"{middle.id}_0" not in clause for clause in middle_pairs)
    assert {position for position in range(1, 4)
            if any(f"quartet_0_{middle.id}_{position}" in clause for clause in middle_pairs)} == {1, 2, 3}
    assert len(projection) == denominator_bits == 4


def test_sat_build_requires_fully_retained_endpoint_differences():
    cipher, trail = _sbox_example()
    trail["components_values"]["upper_plaintext"]["retained_bit_positions"] = [0, 1, 2]
    model = SatBoomerangQuartetModel(cipher)

    with pytest.raises(ValueError, match="Endpoint differences must retain every bit"):
        model.build(trail)


def test_partially_retained_middle_difference_in_vectorized_validation():
    cipher = Cipher("identity", "permutation", ["plaintext"], [8], 8)
    cipher.add_round()
    middle = cipher.add_round_output_component(["plaintext"], [list(range(8))], 8)
    output = cipher.add_cipher_output_component([middle.id], [list(range(8))], 8)
    trail = {"model_type": "boomerang", "components_values": {
        "upper_plaintext": {"value": "0x01"},
        f"lower_{middle.id}": {"value": "0x00", "retained_bit_positions": list(range(7))},
        f"lower_{output.id}": {"value": "0x01"},
    }}

    result = validate_boomerang_trail(cipher, trail, 256, seed=1)

    assert result["trail"]["successes"] == 256


def test_nonreturning_count_matches_exhaustive_trail():
    pytest.importorskip("pyapproxmc")
    cipher, trail = _sbox_example()
    exact = validate_boomerang_trail(cipher, trail, "exhaustive",
                                      exclude_returning_quartets=True)
    result = SatBoomerangQuartetModel(cipher).count(
        trail, exclude_returning_quartets=True,
    )

    assert exact["trail"]["successes"] == result["approximate_count"] == 0


def test_fixed_input_bits_change_denominator_consistently():
    pytest.importorskip("pyapproxmc")
    cipher, trail = _sbox_example()
    fixed = {"mask": 0x8, "value": 0x8, "scope": "initial_pair"}
    exact = validate_boomerang_trail(cipher, trail, "exhaustive",
                                      fixed_input_bits=fixed)
    result = SatBoomerangQuartetModel(cipher).count(trail, fixed_input_bits=fixed)

    assert exact["trail"]["successes"] == result["approximate_count"] == 2
    assert result["input_space_size"] == 8


def test_first_plaintext_scope_can_fix_a_changed_input_bit():
    pytest.importorskip("pyapproxmc")
    cipher, trail = _sbox_example()
    # Of the two choices 0x2 and 0xa, only 0xa follows this trail.
    fixed = {"mask": 0x7, "value": 0x2, "scope": "first_plaintext"}
    result = SatBoomerangQuartetModel(cipher).count(trail, fixed_input_bits=fixed)

    assert result["approximate_count"] == 1
    assert result["input_space_size"] == 2
    assert result["probability"] == 0.5


def test_fixed_trail_feasibility_and_unsat_contradiction():
    pytest.importorskip("pysat.solvers")
    cipher, trail = _sbox_example()
    model = SatBoomerangQuartetModel(cipher)
    feasible = model.check_feasibility(trail, timeout_in_seconds=10)
    assert feasible["status"] == "SATISFIABLE"
    assert int(feasible["first_plaintext"], 16) in (10, 11)

    sliced = model.check_feasibility(
        trail, fixed_input_bits={"mask": 0x7, "value": 0x2, "scope": "first_plaintext"},
        timeout_in_seconds=10,
    )
    assert sliced["status"] == "SATISFIABLE"
    assert sliced["first_plaintext"] == "0xa"

    trail["components_values"]["upper_sbox_0_0"]["value"] = "0x0"
    impossible = model.check_feasibility(trail, timeout_in_seconds=10)
    assert impossible["status"] == "UNSATISFIABLE"
    assert impossible["first_plaintext"] is None


def test_feasibility_panel_keeps_each_key_result():
    pytest.importorskip("pysat.solvers")
    cipher = Cipher("xor_key", "block_cipher", ["plaintext", "key"], [4, 4], 4)
    cipher.add_round()
    mixed = cipher.add_xor_component(
        ["plaintext", "key"], [list(range(4)), list(range(4))], 4,
    )
    output = cipher.add_cipher_output_component([mixed.id], [list(range(4))], 4)
    trail = {"components_values": {
        "upper_plaintext": {"value": "0x1"},
        f"lower_{output.id}": {"value": "0x1"},
    }}
    result = SatBoomerangQuartetModel(cipher).check_feasibility_over_keys(
        trail, [0, 7], workers=2, timeout_in_seconds=10,
    )
    assert result["keys"] == [0, 7]
    assert result["sat_keys"] == 2
    assert result["unsat_keys"] == result["timeout_keys"] == 0


def test_feasibility_api_reports_solver_outcomes_without_optional_pysat(monkeypatch):
    class Solver:
        mode = "sat"

        def __init__(self, name, bootstrap_with):
            assert name == "cadical195"
            self.variable_count = max(abs(literal) for clause in bootstrap_with for literal in clause)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def solve(self):
            if self.mode == "error":
                raise RuntimeError("solver error")
            return self.mode == "sat"

        def get_model(self):
            return list(range(1, self.variable_count + 1))

    class Queue:
        def __init__(self):
            self.items = []

        def put(self, item):
            self.items.append(item)

        def get(self, timeout):
            if not self.items:
                raise Empty
            return self.items.pop(0)

        def close(self):
            pass

    class Process:
        force_timeout = False
        exitcode = 0

        def __init__(self, target, args):
            self.target, self.args = target, args

        def start(self):
            if not self.force_timeout:
                self.target(*self.args)

        def join(self, _timeout=None):
            pass

        def is_alive(self):
            return self.force_timeout

        def terminate(self):
            self.force_timeout = False

    class Context:
        pass

    Context.Queue = Queue
    Context.Process = Process

    package = ModuleType("pysat")
    solvers = ModuleType("pysat.solvers")
    solvers.Solver = Solver
    monkeypatch.setitem(sys.modules, "pysat", package)
    monkeypatch.setitem(sys.modules, "pysat.solvers", solvers)
    monkeypatch.setattr(sat_module.multiprocessing, "get_context", lambda method: Context())
    cipher, trail = _sbox_example()
    model = SatBoomerangQuartetModel(cipher)

    sat = model.check_feasibility(trail, timeout_in_seconds=10)
    assert sat["status"] == "SATISFIABLE"
    assert sat["first_plaintext"] == "0xf"
    Solver.mode = "unsat"
    assert model.check_feasibility(trail)["status"] == "UNSATISFIABLE"
    keyed = Cipher("xor_key", "block_cipher", ["plaintext", "key"], [4, 4], 4)
    keyed.add_round()
    mixed = keyed.add_xor_component(
        ["plaintext", "key"], [list(range(4)), list(range(4))], 4,
    )
    output = keyed.add_cipher_output_component([mixed.id], [list(range(4))], 4)
    keyed_trail = {"components_values": {
        "upper_plaintext": {"value": "0x1"},
        f"lower_{output.id}": {"value": "0x1"},
    }}
    keyed_model = SatBoomerangQuartetModel(keyed)
    panel = keyed_model.check_feasibility_over_keys(keyed_trail, [0, 1], workers=2)
    assert panel["unsat_keys"] == 2
    assert panel["sat_keys"] == panel["timeout_keys"] == 0
    Solver.mode = "error"
    with pytest.raises(RuntimeError, match="solver error"):
        model.check_feasibility(trail)
    Process.force_timeout = True
    assert model.check_feasibility(trail)["status"] == "TIMEOUT"
    with pytest.raises(ValueError, match="positive"):
        model.check_feasibility(trail, timeout_in_seconds=0)
    with pytest.raises(ValueError, match="nonempty and distinct"):
        keyed_model.check_feasibility_over_keys(keyed_trail, [0, 0])


def test_first_plaintext_scope_builds_only_first_input_units():
    cipher, trail = _sbox_example()
    model = SatBoomerangQuartetModel(cipher)
    fixed = {"mask": 0x7, "value": 0x2, "scope": "first_plaintext"}

    clauses, projection, bits = model.build(trail, fixed_input_bits=fixed)

    assert bits == 1
    assert projection == ["quartet_0_plaintext_0"]
    assert "quartet_0_plaintext_2" in clauses
    assert "quartet_1_plaintext_2" not in clauses
    with pytest.raises(ValueError, match="changes fixed input bits"):
        model.build(trail, fixed_input_bits={**fixed, "scope": "initial_pair"})


def test_missing_endpoint_difference_rejected():
    cipher, trail = _sbox_example()
    del trail["components_values"]["lower_cipher_output_1_1"]
    with pytest.raises(ValueError, match="lower output"):
        SatBoomerangQuartetModel(cipher).build(trail)


def test_public_keyed_count_agrees_across_keys():
    pytest.importorskip("pyapproxmc")
    cipher = Cipher("xor_key", "block_cipher", ["plaintext", "key"], [4, 4], 4)
    cipher.add_round()
    mixed = cipher.add_xor_component(
        ["plaintext", "key"], [list(range(4)), list(range(4))], 4,
    )
    cipher.add_cipher_output_component([mixed.id], [list(range(4))], 4)
    model = MznHadipourBoomerangModel(cipher, {
        "top_part_number_of_rounds": 0,
        "middle_part_number_of_rounds": 1,
        "bottom_part_number_of_rounds": 0,
    })
    trail = {"model_type": "boomerang", "components_values": {
        "upper_plaintext": {"value": "0x1"},
        "lower_cipher_output_0_1": {"value": "0x1"},
    }}
    inverse = cipher.cipher_inverse()
    result = model.estimate_boomerang_trail_probability_over_keys(
        trail, [0, 3], inverse_cipher=inverse,
    )

    assert result["mean_probability_over_supplied_keys"] == 1
    assert [item["approximate_count"] for item in result["per_key"]] == [16, 16]
    sampled = model.validate_boomerang_trail_over_keys(
        trail, [0, 3], 16, inverse_cipher=inverse,
    )
    assert sampled["mean_probability_over_supplied_keys"]["trail"] == 1


def test_supplied_inverse_rejects_wrong_graph():
    cipher, _ = _sbox_example()
    wrong = Cipher("identity", "permutation", ["plaintext"], [4], 4)
    wrong.add_round()
    wrong.add_cipher_output_component(["plaintext"], [list(range(4))], 4)
    with pytest.raises(ValueError, match="round-trip"):
        SatBoomerangQuartetModel(cipher, inverse_cipher=wrong.cipher_inverse())


def test_equivalent_ascon_graph_supplies_inverse():
    from claasp.ciphers.permutations.ascon_permutation import AsconPermutation
    from claasp.ciphers.permutations.ascon_sbox_sigma_permutation import (
        AsconSboxSigmaPermutation,
    )

    cipher = AsconPermutation(number_of_rounds=1)
    equivalent = AsconSboxSigmaPermutation(number_of_rounds=1)
    model = SatBoomerangQuartetModel(
        cipher, inverse_cipher=equivalent.cipher_inverse(),
    )
    assert model.data_width == 320


def test_equivalent_aradi_graph_supplies_inverse():
    from claasp.ciphers.block_ciphers.aradi_block_cipher import AradiBlockCipher
    from claasp.ciphers.block_ciphers.aradi_block_cipher_sbox_and_compact_linear_map import (
        AradiBlockCipherSBoxAndCompactLinearMap,
    )

    cipher = AradiBlockCipher(number_of_rounds=1)
    equivalent = AradiBlockCipherSBoxAndCompactLinearMap(number_of_rounds=1)
    model = SatBoomerangQuartetModel(
        cipher, inverse_cipher=equivalent.cipher_inverse(),
    )
    assert model.data_width == 128
