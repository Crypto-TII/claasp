"""
Tests of the SAT XOR quasidifferential model, ported from the tests of the SMT model
(``tests/unit/cipher_modules/models/smt/smt_models/smt_xor_quasidifferential_model_test.py``) with the same expected
results, plus exhaustive checks of the component clauses against Equation (4) of [BR2022]_ and checks that the SAT and
SMT models find the same trails.
"""
import io
import itertools
from collections import Counter
from contextlib import redirect_stdout
from fractions import Fraction

import numpy as np
import pytest

from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
from claasp.cipher_modules.models.sat.solvers import KISSAT_EXT
from claasp.cipher_modules.models.sat.utils import utils as sat_utils
from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import (
    and_quasidifferential_bit_relation,
    cnf_template_from_predicate,
    instantiate_template,
    sbox_qdt,
    sbox_qdt_cnf_template,
    sbox_qdt_cnf_template_for_differential,
)
from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
from claasp.cipher_modules.models.smt.solvers import YICES_EXT, Z3_EXT
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.aradi_block_cipher_sbox import AradiBlockCipherSBox
from claasp.ciphers.block_ciphers.des_block_cipher import DESBlockCipher
from claasp.ciphers.block_ciphers.gift_sbox_block_cipher import GiftSboxBlockCipher
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
from claasp.ciphers.block_ciphers.simeck_block_cipher import SimeckBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.skinny_block_cipher import SkinnyBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.toys.heys_block_cipher import HeysBlockCipher
from claasp.ciphers.toys.toyspn1 import ToySPN1
from claasp.components.modadd_component import ModAdd, sat_quasidifferential_modadd
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT, XOR_QUASIDIFFERENTIAL
from published_results import (
    ARADI_2_ROUNDS_QUASIDIFFERENTIAL,
    GIFT64_3_ROUNDS_CHARACTERISTIC,
    RECTANGLE_3_ROUNDS_QUASIDIFFERENTIAL,
    SIMON32_6_ROUNDS_QUASIDIFFERENTIAL,
    SKINNY64_3_ROUNDS_CHARACTERISTIC,
    SPECK32_6_ROUNDS_QUASIDIFFERENTIAL,
    SPECK32_8_ROUNDS_QUASIDIFFERENTIAL,
    SPECK64_7_ROUNDS_QUASIDIFFERENTIAL,
    aradi_paper_key_mask,
    fixed_state_differences,
    rectangle_paper_bits,
    rectangle_paper_state,
    simon32_states_from_and_differences,
)

SOLVER = KISSAT_EXT

def test_find_lowest_weight_xor_quasidifferential_trail_on_rectangle():
    rectangle = RectangleBlockCipher(number_of_rounds=1)
    sat = SatXorQuasidifferentialModel(rectangle)
    plaintext = set_fixed_variables(INPUT_PLAINTEXT, "not_equal", range(64), (0,) * 64)
    trail = sat.find_lowest_weight_xor_quasidifferential_trail(fixed_values=[plaintext], solver_name=SOLVER)
    assert trail["total_weight"] == 0.0


def test_find_one_xor_quasidifferential_trail_on_simon():
    simon = SimonBlockCipher(number_of_rounds=1)
    sat = SatXorQuasidifferentialModel(simon)
    solution = sat.find_one_xor_quasidifferential_trail(solver_name=SOLVER)
    assert str(solution["cipher"]) == "simon_p32_k64_o32_r1"
    assert solution["solver_name"] == SOLVER
    assert solution["components_values"]["and_0_4"]["weight"] == solution["total_weight"]


def test_compute_trail_sign():
    speck = SpeckBlockCipher(number_of_rounds=6)
    sat = SatXorQuasidifferentialModel(speck)
    trail = sat.find_one_xor_quasidifferential_trail_with_fixed_weight(
        13, fixed_values=_speck_six_round_characteristic(), fixed_masks=sat.boundary_masks(), solver_name=SOLVER
    )
    assert trail["total_weight"] == 13.0
    assert sat.compute_trail_sign(trail) == 1


def test_estimate_fixed_key_probability():
    speck = SpeckBlockCipher(number_of_rounds=6)
    sat = SatXorQuasidifferentialModel(speck)
    fixed_masks = [
        {"component_id": INPUT_PLAINTEXT, "bit_positions": range(32), "bit_values": [0] * 32},
        {"component_id": INPUT_KEY, "bit_positions": range(64), "bit_values": [0] * 64},
        {"component_id": "cipher_output_5_12", "bit_positions": range(32), "bit_values": [0] * 32},
    ]
    result = sat.estimate_fixed_key_probability(
        max_weight=13,
        min_weight=13,
        fixed_values=_speck_six_round_characteristic(),
        fixed_masks=fixed_masks, solver_name=SOLVER,
    )
    assert result["num_trails"] == 1
    assert result["trails"][0]["sign"] == 1
    assert result["estimated_probability"] == 2.0**-13


def test_fork_constraints_tie_branch_masks_by_xor():
    # At a fork the source mask is the XOR of the branch masks, not their
    # equality. Checked against Equation (4) on the copy map F(x) = (x, x):
    # of the 512 three-bit transitions with a non-zero coefficient, all
    # satisfy u = v1 xor v2 and only 8 satisfy u = v1 = v2, so sharing one
    # variable among consumers is a constraint 64 times too strong.
    speck = SpeckBlockCipher(number_of_rounds=2)
    sat = SatXorQuasidifferentialModel(speck)
    variables, constraints = sat._fork_constraints()

    forks = [wire for wire, consumers in sat._wire_consumers.items() if len(consumers) > 1]

    assert len(forks) == 96
    assert len([variable for variable in variables if "_to_" in variable]) == 256
    # The clauses of the fork of plaintext bit 16 are exactly those of qdt_plaintext_16 = XOR(branches).
    branches = ["qdt_plaintext_16_to_modadd_0_1", "qdt_plaintext_16_to_rot_0_3"]
    assert set(sat_utils.cnf_xor("qdt_plaintext_16", branches)) <= set(constraints)
    assert "qdt_plaintext_16 -qdt_plaintext_16_to_modadd_0_1" not in constraints  # not an equality


def test_forked_wires_use_one_mask_variable_per_consumer():
    speck = SpeckBlockCipher(number_of_rounds=2)
    sat = SatXorQuasidifferentialModel(speck)

    modadd = speck.component_from_id("modadd_0_1")
    mask_ids = sat._qdt_input_bit_ids(modadd)

    assert any(mask_id.endswith("_to_modadd_0_1") for mask_id in mask_ids)
    assert all("_to_" not in mask_id or "_to_modadd_0_1" in mask_id for mask_id in mask_ids)


def test_each_read_of_a_wire_gets_its_own_branch():
    # DES's expansion feeds 16 bits of permutation_0_0 into BOTH halves of
    # xor_0_7. Keying a branch by consumer id alone would give the two reads
    # one name, and the fork assertion would then XOR it with itself, where
    # it cancels -- the branch would drop out of the source relation.
    des = DESBlockCipher(number_of_rounds=1)
    sat = SatXorQuasidifferentialModel(des)

    xor = des.component_from_id("xor_0_7")
    mask_ids = sat._qdt_input_bit_ids(xor)

    assert len(mask_ids) == len(set(mask_ids))

    doubly_read = [
        wire
        for wire, consumers in sat._wire_consumers.items()
        if [consumer for consumer, _ in consumers].count("xor_0_7") > 1
    ]
    assert doubly_read

    source_id, position = doubly_read[0]
    _, constraints = sat._fork_constraints()
    source = f"qdt_{source_id}_{position}"
    fork_clauses = [clause for clause in constraints if source in clause.replace("-", "").split()]
    branches = {literal.lstrip("-") for clause in fork_clauses for literal in clause.split() if "_to_xor_0_7" in literal}

    assert {f"{source}_to_xor_0_7", f"{source}_to_xor_0_7_read1"} <= branches


def test_masks_of_unread_cipher_input_bits_are_zero():
    # Half of Speck's key is never read at two rounds. Those mask variables
    # are otherwise free, yet _qdt_get_operands puts them in every blocking
    # clause, so each assignment would count as a distinct trail.
    speck = SpeckBlockCipher(number_of_rounds=2)
    sat = SatXorQuasidifferentialModel(speck)

    constraints = sat._unread_input_mask_constraints()

    assert len(constraints) == 32
    assert all(c.startswith("-qdt_key_") for c in constraints)


def test_masks_of_terminal_output_taps_are_zero():
    # A round-output tap exposes a wire without consuming it, so it is not a
    # coordinate of the function the trail describes. Left free, its fork
    # branch lets the solver dump mask into the tap and decouple the rounds.
    # The cipher output is excluded: its bits ARE output coordinates.
    speck = SpeckBlockCipher(number_of_rounds=2)
    sat = SatXorQuasidifferentialModel(speck)

    constraints = sat._terminal_tap_mask_constraints()
    tapped = {c.removeprefix("-qdt_").rsplit("_", 1)[0] for c in constraints}

    assert "intermediate_output_0_6" in tapped
    assert not any("cipher_output" in c for c in constraints)


def test_sbox_with_a_non_power_of_two_qdt_is_refused():
    # The weight of a transition is -log2|coefficient| and the model encodes
    # it as an integer, so a coefficient of 3/8 would be silently recorded as
    # weight 1. The differential models already refuse such an S-box through
    # check_table_feasibility; this is the QDT-side counterpart.
    sat = SatXorQuasidifferentialModel(HeysBlockCipher(number_of_rounds=1))

    with pytest.raises(ValueError, match="not a power of two"):
        sat.build_xor_quasidifferential_trail_model(weight=2)


def test_gift_is_modelled_when_the_characteristic_avoids_the_unencodable_differentials():
    # GIFT's S-box holds 3/8 on two of its differentials and powers of two on
    # the rest, so a characteristic using neither of those two is encodable.
    # Three rounds of the characteristic of eprint 2025/1031 weigh 14 and have
    # two trails, summing to 2 * 2^-14 for the all-zero key.
    gift = GiftSboxBlockCipher(block_bit_size=64, number_of_rounds=3).remove_key_schedule()
    differences = {
        INPUT_PLAINTEXT: 0x0000000000000202,
        "intermediate_output_0_24": 0x0000000500000005,
        "intermediate_output_1_26": 0x0000000002020000,
        "cipher_output_2_26": 0x0000005000000050,
    }
    fixed_values = [
        set_fixed_variables(input_id, "equal", range(16), (0,) * 16)
        for input_id in gift.inputs
        if input_id.startswith("key")
    ] + [
        set_fixed_variables(component_id, "equal", range(64), integer_to_bit_list(difference, 64, "big"))
        for component_id, difference in differences.items()
    ]
    sat = SatXorQuasidifferentialModel(gift)

    result = sat.estimate_fixed_key_probability(
        min_weight=14, max_weight=14, fixed_values=fixed_values, key=0, solver_name=SOLVER
    )

    assert result["num_trails_found"] == 2
    assert result["estimated_probability"] == 2.0**-13


def test_model_admits_the_masks_of_equation_4():
    admissible = [
        (0x00, 0x00, 1),   # coefficient +0.5000
        (0x40, 0x42, 2),   # coefficient -0.2500
        (0x40, 0x53, 2),   # coefficient +0.2500
        (0x80, 0x0F, 3),   # coefficient +0.1250
        (0x80, 0x1E, 3),   # coefficient -0.1250
    ]

    for input_mask, output_mask, weight in admissible:
        result = _solve_speck8_with_masks(input_mask, output_mask, weight)
        assert result["status"] == "SATISFIABLE", (
            f"an admissible mask was rejected: u={input_mask:#04x} "
            f"v={output_mask:#04x} weight {weight}"
        )


def test_model_rejects_the_masks_outside_equation_4():
    # The direction that matters whenever a constraint is relaxed: the risk
    # then is over-permissiveness, which no SATISFIABLE assertion can catch.
    inadmissible = [(0x00, 0x01), (0x00, 0x02), (0x00, 0x03)]

    for input_mask, output_mask in inadmissible:
        for weight in (1, 2, 3):
            result = _solve_speck8_with_masks(input_mask, output_mask, weight)
            assert result["status"] == "UNSATISFIABLE", (
                f"an impossible mask was accepted: u={input_mask:#04x} "
                f"v={output_mask:#04x} weight {weight}"
            )


def _solve_speck8_with_masks(input_mask, output_mask, weight):
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
    sat = SatXorQuasidifferentialModel(speck)

    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(16), (0,) * 16),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(8), integer_to_bit_list(0x01, 8, "big")),
        set_fixed_variables("cipher_output_0_6", "equal", range(8), integer_to_bit_list(0x19, 8, "big")),
    ]

    sat.build_xor_quasidifferential_trail_model(weight=weight, fixed_variables=fixed_values)
    sat._constrain_weight_exactly(weight)

    masks = [
        {"component_id": INPUT_PLAINTEXT, "bit_positions": range(8),
         "bit_values": integer_to_bit_list(input_mask, 8, "big")},
        {"component_id": "cipher_output_0_6", "bit_positions": range(8),
         "bit_values": integer_to_bit_list(output_mask, 8, "big")},
    ]
    sat._apply_fixed_masks(masks)

    return sat.solve(XOR_QUASIDIFFERENTIAL, solver_name=SOLVER)


def _simon_six_round_characteristic():
    cipher = SimonBlockCipher(number_of_rounds=6)
    differences = [0x00400110, 0x00100040, 0x00000010, 0x00100000, 0x00400010, 0x01100040, 0x01100040]
    taps = [c.id for c in cipher.all_components()
            if c.description[0] in ("round_output", "cipher_output")]

    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(64), (0,) * 64),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(32),
                            integer_to_bit_list(0x01100400, 32, "big")),
    ]
    for component_id, difference in zip(taps, differences):
        fixed_values.append(
            set_fixed_variables(component_id, "equal", range(32),
                                integer_to_bit_list(difference, 32, "big"))
        )

    boundary_masks = [
        {"component_id": INPUT_PLAINTEXT, "bit_positions": range(32), "bit_values": [0] * 32},
        {"component_id": "cipher_output_5_13", "bit_positions": range(32), "bit_values": [0] * 32},
    ]

    return cipher, fixed_values, boundary_masks


def test_estimate_fixed_key_probability_applies_the_key_factor():
    # This weight-12 Simon characteristic has four trails with zero boundary
    # masks: the characteristic itself, two weight-14 corrections of opposite
    # sign carrying disjoint key masks A and B, and a weight-16 trail carrying
    # A xor B. The probability therefore depends on the key only through
    # chi_A(k) and chi_B(k), and the average is NOT the fixed-key value.
    cipher, fixed_values, boundary_masks = _simon_six_round_characteristic()

    def probability(key):
        return SatXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
            max_weight=16, min_weight=12,
            fixed_values=fixed_values, fixed_masks=boundary_masks, key=key, solver_name=SOLVER,
        )

    average = probability(None)
    assert average["averaged_over_keys"] is True
    assert average["num_trails"] == 1           # only the zero-key-mask trail survives averaging
    assert average["num_trails_found"] == 4
    assert average["estimated_probability"] == 2.0**-12

    zero_key = probability(0)
    assert zero_key["averaged_over_keys"] is False
    assert zero_key["num_trails"] == 4
    assert zero_key["estimated_probability"] == 2.0**-12 - 2 * 2.0**-14 + 2.0**-16

    # 0x8000 is a single bit of A and lies outside B, so it flips chi_A only.
    flipped = probability(0x8000)
    assert flipped["estimated_probability"] == 2.0**-12 - 2.0**-16
    assert flipped["estimated_probability"] != zero_key["estimated_probability"]


def test_trail_sign_does_not_depend_on_solve_order():
    # compute_trail_sign reconstructs input masks from the solver assignment.
    # Held on the model, that assignment is overwritten by every later solve,
    # so a stored solution would be scored with the LAST trail's masks. Each
    # solution carries its own, so the order of the calls cannot matter.
    cipher, fixed_values, boundary_masks = _simon_six_round_characteristic()
    sat = SatXorQuasidifferentialModel(cipher)

    solutions = [
        solution
        for weight in (12, 14)
        for solution in sat._solutions_at_weight(weight, fixed_values, boundary_masks, SOLVER, None, None)[0]
    ]
    assert len(solutions) == 3

    forwards = [sat.compute_trail_sign(solution) for solution in solutions]
    backwards = [sat.compute_trail_sign(solution) for solution in reversed(solutions)]

    assert forwards == list(reversed(backwards))
    assert len(set(forwards)) > 1        # otherwise the check proves nothing
    assert all(solution["qdt_variable_assignment"] for solution in solutions)


def test_weights_the_sequential_counter_cannot_express():
    # The exact weight is "at least w" on top of "at most w", over the n weight indicators. At w == n every
    # indicator is fixed, and above n the model must be unsatisfiable, not fail. On 8-bit Speck at one round n is
    # 4, so these edges sit right inside the range a caller would naturally ask for.
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
    sat = SatXorQuasidifferentialModel(speck)

    sat.build_xor_quasidifferential_trail_model(weight=1)
    indicators = len([v for v in sat._variables_list if v.startswith("hw_")])
    assert indicators == 4

    assert sat.find_one_xor_quasidifferential_trail_with_fixed_weight(indicators - 1, solver_name=SOLVER)["total_weight"] == 3.0

    for weight in (indicators, indicators + 1, indicators + 3):
        assert sat.find_one_xor_quasidifferential_trail_with_fixed_weight(weight, solver_name=SOLVER)["total_weight"] is None


def test_fixed_key_probability_matches_brute_force_on_an_spn():
    # The end-to-end reference so far was 8-bit Speck, an ARX: the S-box path
    # had never been compared with a measured probability. ToySPN1 is a 6-bit
    # SPN -- round-key XOR, two 3-bit S-boxes, a rotation -- so a
    # differential's exact probability can be counted over all 64 plaintexts,
    # for any key, and held against the signed sum of its trails.
    #
    # The comparison is made key by key, not only on the average: averaging
    # keeps only the zero-key-mask trails, so it would leave both the key
    # masks and the signs untested.
    toyspn = ToySPN1(number_of_rounds=2)
    delta_in, delta_out = 0x02, 0x20

    sat = SatXorQuasidifferentialModel(toyspn)
    sat.build_xor_quasidifferential_trail_model()
    indicators = len([v for v in sat._variables_list if v.startswith("hw_")])
    assert indicators == 8          # no trail can weigh more, so the sum below is complete

    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(6), (0,) * 6),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(6), integer_to_bit_list(delta_in, 6, "big")),
        set_fixed_variables("cipher_output_1_6", "equal", range(6), integer_to_bit_list(delta_out, 6, "big")),
    ]
    boundary_masks = [
        {"component_id": INPUT_PLAINTEXT, "bit_positions": range(6), "bit_values": [0] * 6},
        {"component_id": "cipher_output_1_6", "bit_positions": range(6), "bit_values": [0] * 6},
    ]

    # key=0 keeps every trail in the list, each with its own key mask, so the
    # sum can be re-evaluated for the other keys without solving again.
    result = SatXorQuasidifferentialModel(toyspn).estimate_fixed_key_probability(
        max_weight=indicators, min_weight=0,
        fixed_values=fixed_values, fixed_masks=boundary_masks, key=0, solver_name=SOLVER,
    )
    trails = result["trails"]
    assert len(trails) == 4
    assert len([trail for trail in trails if trail["key_mask"]]) == 2

    def from_trails(key):
        return sum(
            (-1) ** bin(trail["key_mask"] & key).count("1") * trail["sign"] * 2.0 ** -trail["weight"]
            for trail in trails
        )

    def brute_force(key):
        outputs = [toyspn.evaluate([plaintext, key]) for plaintext in range(64)]
        hits = sum(1 for plaintext in range(64) if outputs[plaintext] ^ outputs[plaintext ^ delta_in] == delta_out)
        return hits / 64

    measured = {key: brute_force(key) for key in (0x00, 0x01, 0x02, 0x05, 0x0A, 0x3F)}

    assert set(measured.values()) == {0.0, 0.125, 0.25}      # otherwise the keys prove nothing
    for key, exact in measured.items():
        assert from_trails(key) == exact

    # The average is a different quantity, and the model says so itself.
    average = sum(trail["sign"] * 2.0 ** -trail["weight"] for trail in trails if trail["key_mask"] == 0)
    assert average == 0.125
    assert average != measured[0x00]


def test_enumeration_bounds_report_truncation():
    cipher, fixed_values, boundary_masks = _simon_six_round_characteristic()

    exact = 2.0**-12 - 2 * 2.0**-14 + 2.0**-16

    bounded = SatXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
        max_weight=16, min_weight=12,
        fixed_values=fixed_values, fixed_masks=boundary_masks, key=0,
        max_trails_per_weight=1, solver_name=SOLVER,
    )
    assert bounded["truncated"] is True
    assert bounded["truncated_weights"] == [12, 14, 16]
    assert bounded["num_trails"] == 3              # one of the two at weight 14 is missing
    assert bounded["estimated_probability"] != exact

    # timeout_per_weight=0 stops after the first trail of each weight too,
    # which makes the time-based bound checkable without a slow test.
    timed = SatXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
        max_weight=16, min_weight=12,
        fixed_values=fixed_values, fixed_masks=boundary_masks, key=0,
        timeout_per_weight=0, solver_name=SOLVER,
    )
    assert timed["truncated_weights"] == bounded["truncated_weights"]
    assert timed["estimated_probability"] == bounded["estimated_probability"]

    # Unbounded, the same call is exhaustive and says so.
    speck = SpeckBlockCipher(number_of_rounds=6)
    fixed_masks = [
        {"component_id": INPUT_PLAINTEXT, "bit_positions": range(32), "bit_values": [0] * 32},
        {"component_id": INPUT_KEY, "bit_positions": range(64), "bit_values": [0] * 64},
        {"component_id": "cipher_output_5_12", "bit_positions": range(32), "bit_values": [0] * 32},
    ]
    exhaustive = SatXorQuasidifferentialModel(speck).estimate_fixed_key_probability(
        max_weight=13, min_weight=13,
        fixed_values=_speck_six_round_characteristic(), fixed_masks=fixed_masks, solver_name=SOLVER,
    )
    assert exhaustive["truncated"] is False
    assert exhaustive["truncated_weights"] == []
    assert exhaustive["estimated_probability"] == 2.0**-13


def _speck_six_round_characteristic():
    differences = {
        INPUT_PLAINTEXT: 0x02110A04,
        "intermediate_output_0_6": 0x28000010,
        "intermediate_output_1_12": 0x00400000,
        "intermediate_output_2_12": 0x80008000,
        "intermediate_output_3_12": 0x81008102,
        "intermediate_output_4_12": 0x8000840A,
        "cipher_output_5_12": 0x850A9520,
    }
    fixed_values = [set_fixed_variables(INPUT_KEY, "equal", range(64), (0,) * 64)]
    for component_id, difference in differences.items():
        bit_values = [(difference >> (31 - i)) & 1 for i in range(32)]
        fixed_values.append(set_fixed_variables(component_id, "equal", range(32), bit_values))

    return fixed_values


def _rectangle_three_round_key_alternating():
    """The first three rounds of the 14-round RECTANGLE characteristic of
    Beyne & Rijmen, CRYPTO 2022, Table 11, differential i, on the
    key-alternating form.

    The paper prints the 4x16 state column-major (bit 4*col + row) and CLAASP
    stores it row-major (bit 16*row + col), so these are the paper's rows 0, 2,
    4 and 6 transposed.
    """
    rectangle = RectangleBlockCipher(number_of_rounds=3).remove_key_schedule()
    differences = {
        INPUT_PLAINTEXT: 0x0000010021000000,
        "intermediate_output_0_31": 0x0000020042000000,
        "intermediate_output_1_31": 0x0000040084000000,
        "intermediate_output_2_32": 0x0000080008010000,
    }
    fixed_values = [
        set_fixed_variables(input_id, "equal", range(64), (0,) * 64)
        for input_id in rectangle.inputs
        if input_id.startswith("key")
    ]
    for component_id, difference in differences.items():
        fixed_values.append(
            set_fixed_variables(component_id, "equal", range(64), integer_to_bit_list(difference, 64, "big"))
        )

    return rectangle, fixed_values


def test_sbox_differences_are_derived_from_the_characteristic():
    rectangle, fixed_values = _rectangle_three_round_key_alternating()
    sat = SatXorQuasidifferentialModel(rectangle)
    assert sat.sbox_differences == {}

    sat.build_xor_quasidifferential_trail_model(fixed_variables=fixed_values)

    sboxes = [component.id for component in rectangle.all_components() if component.type == "sbox"]
    assert len(sboxes) == 48
    assert sorted(sat.sbox_differences) == sorted(sboxes)


def test_sbox_constraints_are_restricted_to_the_derived_differences():
    rectangle, fixed_values = _rectangle_three_round_key_alternating()
    sbox = next(component for component in rectangle.all_components() if component.type == "sbox")

    unrestricted = SatXorQuasidifferentialModel(rectangle)
    _, before = sbox.sat_xor_quasidifferential_propagation_constraints(unrestricted)

    restricted = SatXorQuasidifferentialModel(rectangle)
    restricted.build_xor_quasidifferential_trail_model(fixed_variables=fixed_values)
    _, after = sbox.sat_xor_quasidifferential_propagation_constraints(restricted)

    # The full table has 10885 transitions; with the differences decided, they are unit clauses and only the
    # masks and weights of one differential remain, in far fewer clauses.
    assert len(sbox_qdt(tuple(sbox.description), 4, 4)[1]) == 10885
    assert len(after) < len(before)
    unit_clauses = [clause for clause in after if " " not in clause]
    assert {clause.lstrip("-") for clause in unit_clauses} >= set(sbox._generate_input_ids() + sbox._generate_output_ids())


def test_averaged_probability_agrees_with_the_differential_model():
    """Theorem 4.3: averaging over keys leaves only the zero-key-mask trail, so
    the quasidifferential model must reproduce the characteristic weight that
    the differential model reports, by a completely separate route."""
    rectangle, fixed_values = _rectangle_three_round_key_alternating()
    weight = SatXorDifferentialModel(rectangle).find_one_xor_differential_trail(
        fixed_values=fixed_values, solver_name=SOLVER
    )["total_weight"]
    assert weight == 15.0

    sat = SatXorQuasidifferentialModel(rectangle)
    average = sat.estimate_fixed_key_probability(
        min_weight=15, max_weight=17, fixed_values=fixed_values, fixed_masks=sat.boundary_masks(), solver_name=SOLVER
    )

    assert not average["truncated"]
    assert average["num_trails"] == 1
    assert average["estimated_probability"] == 2.0**-15


def test_fixed_key_probability_on_a_key_alternating_cipher():
    """For one key nothing cancels, so the extra weight-17 trail counts too and
    the answer differs from the average."""
    rectangle, fixed_values = _rectangle_three_round_key_alternating()
    sat = SatXorQuasidifferentialModel(rectangle)

    result = sat.estimate_fixed_key_probability(
        min_weight=15, max_weight=17, fixed_values=fixed_values,
        fixed_masks=sat.boundary_masks(), key=0, solver_name=SOLVER,
    )

    assert not result["truncated"]
    assert result["num_trails"] == 2
    assert result["estimated_probability"] == 2.0**-15 + 2.0**-17


def _speck8_one_round():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
    return speck, SatXorQuasidifferentialModel(speck)


def test_find_one_trail_honours_fixed_masks():
    _, sat = _speck8_one_round()
    trail = sat.find_one_xor_quasidifferential_trail(fixed_masks=sat.boundary_masks(), solver_name=SOLVER)
    assert int(trail["components_values"][INPUT_PLAINTEXT]["mask"], 16) == 0
    assert int(trail["components_values"]["cipher_output_0_6"]["mask"], 16) == 0


def test_find_all_trails_at_a_weight_honour_fixed_masks():
    _, sat = _speck8_one_round()
    assert len(sat.find_all_xor_quasidifferential_trails_with_fixed_weight(0, solver_name=SOLVER)) == 96
    assert len(
        sat.find_all_xor_quasidifferential_trails_with_fixed_weight(0, fixed_masks=sat.boundary_masks(), solver_name=SOLVER)
    ) == 3


def test_find_all_trails_up_to_a_weight_pass_fixed_masks_through():
    _, sat = _speck8_one_round()
    assert len(sat.find_all_xor_quasidifferential_trails_with_weight_at_most(0, solver_name=SOLVER)) == 96
    assert len(
        sat.find_all_xor_quasidifferential_trails_with_weight_at_most(0, fixed_masks=sat.boundary_masks(), solver_name=SOLVER)
    ) == 3


@pytest.mark.parametrize("rotation", [-9, -5, -3, -2, -1, 0, 1, 2, 3, 5, 9])
def test_rotation_masks_match_the_actual_width_normalized_permutation(rotation):
    from claasp.ciphers.single_component_ciphers.rotate_cipher import RotateCipher

    cipher = RotateCipher(bit_size=2, rotation_amount=rotation)
    output = cipher.all_components()[-1].id
    expected = cipher.evaluate([1])
    differences = [
        set_fixed_variables(name, "equal", range(2), integer_to_bit_list(value, 2, "big"))
        for name, value in ((INPUT_PLAINTEXT, 1), (output, expected))
    ]
    for target_mask, status in ((expected, "SATISFIABLE"), (expected ^ 1, "UNSATISFIABLE")):
        model = SatXorQuasidifferentialModel(cipher)
        masks = [
            {"component_id": name, "bit_positions": range(2),
             "bit_values": integer_to_bit_list(value, 2, "big")}
            for name, value in ((INPUT_PLAINTEXT, 1), (output, target_mask))
        ]
        result = model.find_one_xor_quasidifferential_trail_with_fixed_weight(
            0, fixed_values=differences, fixed_masks=masks, solver_name=SOLVER
        )
        assert result["status"] == status
    component = cipher.component_from_id("rot_0_0")
    bit_map = model._difference_bit_map(component)
    predicted = sum(((1 >> (1 - source)) & 1) << (1 - target)
                    for target, source in enumerate(bit_map))
    assert predicted == expected


@pytest.mark.parametrize('producer',['tap','xor','rotate'])
def test_unused_internal_output_bits_do_not_create_fixed_key_trails(producer):
    from claasp.cipher import Cipher
    cipher=Cipher('partial_parameter_projection','block_cipher',['plaintext','key'],[2,4],2)
    cipher.add_round()
    if producer=='tap':
        projection=cipher.add_intermediate_output_component(['key'],[list(range(4))],4,'key_state')
    elif producer=='xor':
        zero=cipher.add_constant_component(4,0)
        projection=cipher.add_xor_component(['key',zero.id],[list(range(4)),list(range(4))],4)
    else:
        projection=cipher.add_rotate_component(['key'],[list(range(4))],4,1)
    mixed=cipher.add_xor_component(['plaintext',projection.id],[[0,1],[0,1]],2)
    output=cipher.add_cipher_output_component([mixed.id],[[0,1]],2)
    fixed=[set_fixed_variables('plaintext','equal',[0,1],[0,1]),
           set_fixed_variables('key','equal',list(range(4)),[0]*4),
           set_fixed_variables(output.id,'equal',[0,1],[0,1])]
    masks=[dict(component_id=name,bit_positions=[0,1],bit_values=[0,0])
           for name in ['plaintext',output.id]]
    result=SatXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
        min_weight=0,max_weight=0,fixed_values=fixed,fixed_masks=masks,key=0, solver_name=SOLVER)
    assert not result['truncated']
    assert result['num_trails_found']==1
    for key in range(16):
        observed=sum(cipher.evaluate([x,key])^cipher.evaluate([x^1,key])==1 for x in range(4))/4
        estimated=sum((-1)**((trail['key_mask']&key).bit_count())*trail['sign']*2.0**-trail['weight']
                      for trail in result['trails'])
        assert observed==estimated==1.0


def test_trail_basis_average_hint_and_weight_without_characteristic():
    # 0x1f -> 0x29 over two rounds: four characteristics of weight 8, none lighter, two of them
    # with 16 deterministic trails, so listing prints the hint. The output is caught with
    # redirect_stdout, since capsys is not available with pytest-isolate.
    cipher = ToySPN1(number_of_rounds=2)
    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(6), (0,) * 6),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(6), integer_to_bit_list(0x1F, 6, "big")),
        set_fixed_variables("cipher_output_1_6", "equal", range(6), integer_to_bit_list(0x29, 6, "big")),
    ]
    output = io.StringIO()
    with redirect_stdout(output):
        listed, with_basis = (
            SatXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
                8, min_weight=8, fixed_values=fixed_values, use_trail_basis=use_trail_basis, solver_name=SOLVER
            )
            for use_trail_basis in (False, True)
        )
    assert "deterministic trails" in output.getvalue()
    assert listed["estimated_probability"] == with_basis["estimated_probability"] == 2.0**-6

    # no characteristic of weight 7: a proved answer, with probability 0 for every key
    sat = SatXorQuasidifferentialModel(cipher)
    basis = sat.find_deterministic_xor_quasidifferential_trail_basis(7, fixed_values=fixed_values, solver_name=SOLVER)
    assert basis["status"] == "UNSATISFIABLE"
    assert basis["characteristic"] is None
    assert basis["trails"] == []
    assert basis["probability_in_class"] == 0.0


def _hits_per_key(cipher, delta_in, delta_out):
    """For each of the 64 keys of a 6-bit ToySPN1, how many of the 64 plaintexts follow delta_in -> delta_out."""
    keys = np.repeat(np.arange(64, dtype=np.uint8), 64).reshape(1, -1)
    plaintexts = np.tile(np.arange(64, dtype=np.uint8), 64)

    def encrypt(values):
        return np.asarray(cipher.evaluate_vectorized([values.reshape(1, -1), keys])[0]).reshape(-1)

    hits = (encrypt(plaintexts) ^ encrypt(plaintexts ^ delta_in)) == delta_out
    return [int(hits_of_key) for hits_of_key in hits.reshape(64, 64).sum(axis=1)]


def test_fixed_key_probability_distribution_of_a_differential_matches_counting():
    # 0x02 -> 0x20 over three rounds: two characteristics of weight 6, with weak-key classes of a
    # half and a quarter of the keys. The bound 8 is above their weight, so each basis has to be
    # searched at the weight of its own characteristic.
    cipher = ToySPN1(number_of_rounds=3)
    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(6), (0,) * 6),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(6), integer_to_bit_list(0x02, 6, "big")),
        set_fixed_variables("cipher_output_2_6", "equal", range(6), integer_to_bit_list(0x20, 6, "big")),
    ]
    result = SatXorQuasidifferentialModel(cipher).estimate_fixed_key_probability_distribution(
        8, fixed_values=fixed_values, solver_name=SOLVER
    )
    assert sorted(basis["weak_key_fraction"] for basis in result["bases"]) == [Fraction(1, 4), Fraction(1, 2)]

    counted = {}
    for hits in _hits_per_key(cipher, 0x02, 0x20):
        counted[hits / 64] = counted.get(hits / 64, 0) + Fraction(1, 64)
    assert result["distribution"] == counted == {0.0: Fraction(1, 4), 2.0**-4: Fraction(3, 4)}


def test_trail_basis_gives_the_same_sum_as_listing_every_trail():
    # 0x04 -> 0x14 over three rounds: characteristics of weight 6 (d = 1) and 8 (d = 3), and four
    # trails of weight 7 above the first one. Weight 12 is every hw_ indicator, so both sums are
    # complete and must equal counting for every key.
    cipher = ToySPN1(number_of_rounds=3)
    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(6), (0,) * 6),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(6), integer_to_bit_list(0x04, 6, "big")),
        set_fixed_variables("cipher_output_2_6", "equal", range(6), integer_to_bit_list(0x14, 6, "big")),
    ]
    listed, with_basis = (
        SatXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
            12, fixed_values=fixed_values, key=0, use_trail_basis=use_trail_basis, solver_name=SOLVER
        )
        for use_trail_basis in (False, True)
    )
    assert (len(listed["trails"]), len(with_basis["trails"])) == (14, 4)

    def parity(value):
        return bin(value).count("1") % 2

    hits_per_key = _hits_per_key(cipher, 0x04, 0x14)
    for key in range(64):
        listed_sum = sum(
            (-1) ** parity(t["key_mask"] & key) * t["sign"] * 2.0 ** -t["weight"] for t in listed["trails"]
        )
        basis_sum = sum(
            (-1) ** parity(t["key_mask"] & key) * t["sign"] * 2.0 ** -t["weight"] for t in with_basis["trails"]
        ) + sum(
            basis["probability_in_class"]
            for basis in with_basis["bases"]
            if all(parity(mask & key) == value for mask, value in basis["key_equations"])
        )
        assert listed_sum == basis_sum == hits_per_key[key] / 64


# Search for a differential whose probability is the same for every key. The arithmetic of
# key_dependence_of_quasidifferential_trails needs no solver and is tested with the SMT model.


def _toyspn1_characteristics(number_of_rounds, delta_in, delta_out, max_weight):
    """The SAT model and every characteristic of weight at most max_weight joining those ends, by weight."""
    sat = SatXorQuasidifferentialModel(ToySPN1(number_of_rounds=number_of_rounds))
    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(6), (0,) * 6),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(6), integer_to_bit_list(delta_in, 6, "big")),
        set_fixed_variables(
            f"cipher_output_{number_of_rounds - 1}_6", "equal", range(6), integer_to_bit_list(delta_out, 6, "big")
        ),
    ]
    characteristics = sat._characteristics(max_weight, fixed_values, SOLVER)
    return sat, sorted(characteristics, key=lambda characteristic: characteristic["total_weight"])


def _counted_distribution(number_of_rounds, delta_in, delta_out):
    """The distribution {probability: share of keys} of a ToySPN1 differential, counted over every key."""
    counts = Counter(_hits_per_key(ToySPN1(number_of_rounds=number_of_rounds), delta_in, delta_out))
    return {hits / 64: Fraction(count, 64) for hits, count in counts.items()}


def test_check_xor_differential_key_dependence_over_a_differential_and_one_characteristic():
    # 0x09 -> 0x29 over two rounds: four characteristics of weight 8 and 32 trails. One of them alone
    # has eight trails and key masks of rank 3.
    sat, characteristics = _toyspn1_characteristics(2, 0x09, 0x29, 8)

    checked = sat.check_xor_differential_key_dependence(characteristics[0], solver_name=SOLVER)
    assert (checked["characteristics"], len(checked["trails"]), checked["key_independent"]) == (4, 32, False)
    assert checked["dependence"]["distribution"] == _counted_distribution(2, 0x09, 0x29)

    alone = sat.check_xor_differential_key_dependence(characteristics[0], scope="characteristic", solver_name=SOLVER)
    assert (alone["characteristics"], len(alone["trails"]), alone["dependence"]["key_mask_rank"]) == (1, 8, 3)
    assert alone["dependence"]["distribution"] == {0.0: Fraction(7, 8), 2.0**-5: Fraction(1, 8)}


def test_check_xor_differential_key_dependence_does_not_rest_on_the_lightest_characteristic():
    # 0x04 -> 0x14 over three rounds: characteristics of weight 6 and 8. Started from either, the weights 6 to 8
    # must give the same trails.
    sat, characteristics = _toyspn1_characteristics(3, 0x04, 0x14, 8)
    assert [characteristic["total_weight"] for characteristic in characteristics] == [6.0, 8.0]

    from_heavier = sat.check_xor_differential_key_dependence(characteristics[1], solver_name=SOLVER)
    from_lightest = sat.check_xor_differential_key_dependence(characteristics[0], extra_weight=2, solver_name=SOLVER)

    def records(checked):
        return sorted((trail["weight"], trail["sign"], trail["key_mask"]) for trail in checked["trails"])

    assert {weight for weight, _, _ in records(from_lightest)} == {6.0, 7.0, 8.0}
    assert records(from_heavier) == records(from_lightest)
    assert from_heavier["window"] == [6, 8]


def test_list_xor_differentials_returns_distinct_ends_by_increasing_weight():
    sat = SatXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))

    differentials = sat.list_xor_differentials(3, solver_name=SOLVER)
    assert [differential["weight"] for differential in differentials] == [2, 2, 2]
    assert len({(d["input_difference"], d["output_difference"]) for d in differentials}) == 3

    heavier = sat.list_xor_differentials(2, min_weight=3, solver_name=SOLVER)
    assert [differential["weight"] for differential in heavier] == sorted(d["weight"] for d in heavier)
    assert min(differential["weight"] for differential in heavier) >= 3


def test_find_key_independent_xor_differential():
    # One round: the key is added before the only S-box layer, so the first candidate is independent.
    result = SatXorQuasidifferentialModel(ToySPN1(number_of_rounds=1)).find_key_independent_xor_differential(
        max_candidates=4, prefilter=True, solver_name=SOLVER
    )
    assert (result["found"], result["candidates_tried"]) == (True, 1)
    differential = result["differential"]
    assert (differential["scope"], differential["verdict"]) == ("differential", "no trail reads a key bit")
    delta_in, delta_out = int(differential["input_difference"], 16), int(differential["output_difference"], 16)
    assert _counted_distribution(1, delta_in, delta_out) == {differential["probability"]: Fraction(1, 1)}

    # Two rounds, given ends: 0x09 -> 0x29 depends on the key, over its whole cluster.
    sat = SatXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))
    result = sat.find_key_independent_xor_differential(candidates=[(0x09, 0x29)], solver_name=SOLVER)
    assert (result["found"], result["candidates_tried"]) == (False, 1)
    rejected = result["candidates"][0]
    assert (rejected["input_difference"], rejected["weight"], rejected["characteristics"]) == ("0x09", 8, 4)
    assert rejected["verdict"] == "the probability DEPENDS on the key"


def test_a_key_difference_makes_another_differential():
    # The plaintext and output differences are pinned and the key difference is left free, so every differential
    # listed has the same two ends and only the key difference tells them apart: ruling out the ends alone would stop
    # the list at the first one.
    toyspn = ToySPN1(number_of_rounds=1)
    pinned = [
        set_fixed_variables(id_, "equal", range(6), integer_to_bit_list(value, 6, "big"))
        for id_, value in ((INPUT_PLAINTEXT, 0x09), ("cipher_output_0_6", 0x29))
    ]
    for model, solver_name in _sat_and_smt(toyspn):
        differentials = model.list_xor_differentials(4, fixed_values=pinned, solver_name=solver_name)
        assert len(differentials) == 4
        assert {(d["input_difference"], d["output_difference"]) for d in differentials} == {("0x09", "0x29")}
        assert len({d["other_input_differences"][INPUT_KEY] for d in differentials}) == 4


def test_the_default_search_keeps_every_round_key_difference_zero():
    # Without key schedule ToySPN1 has one key input per round, and a free round-key difference can cancel the
    # plaintext difference at weight 0. The default search is the single-key one, as on the cipher with its key
    # schedule, whose lightest differentials over two rounds weigh 4.
    cipher = ToySPN1(number_of_rounds=2).remove_key_schedule()
    for model, solver_name in _sat_and_smt(cipher):
        differentials = model.list_xor_differentials(2, solver_name=solver_name)
        assert [d["weight"] for d in differentials] == [4, 4]
        assert all(set(d["other_input_differences"].values()) == {"0x00"} for d in differentials)

        result = model.find_key_independent_xor_differential(max_candidates=2, solver_name=solver_name)
        assert all(set(d["other_input_differences"].values()) == {"0x00"} for d in result["candidates"])


# Validation against the quasidifferential trails published by Beyne and Rijmen, CRYPTO 2022 (see published_results).
# Each search fixes every difference of a published characteristic and zero masks at its ends, keeps independent round
# keys, as the paper does, and lists every trail of the weights asked for.


def _trails_by_weight(cipher, fixed_values, weights, fixed_masks=None):
    """Every trail of each weight in ``weights``, with its sign and key masks, for the characteristic fixed."""
    result = SatXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
        max(weights), min_weight=min(weights), fixed_values=fixed_values, fixed_masks=fixed_masks, key=0, solver_name=SOLVER
    )
    assert not result["truncated"]
    trails = {weight: [] for weight in weights}
    for trail in result["trails"]:
        trails[int(trail["weight"])].append(trail)

    return trails


def _key_masks(trail):
    """The non-zero masks of the round keys of ``trail``, by key input."""
    return {input_id: mask for input_id, mask in trail["key_mask_per_input"].items() if mask}


def _by_items(masks):
    """A sort key for masks by key input."""
    return sorted(masks.items())


def _round_key_masks(masks_by_round, key_suffix):
    """Masks given by the paper's round numbers, from 1, as masks by key input of a cipher without key schedule."""
    return {f"key_{round_number - 1}_{key_suffix}": mask for round_number, mask in masks_by_round.items()}


def _key_integer(cipher, values_by_round):
    """
    The integer of the key inputs of a cipher without key schedule, in the order of its inputs, for round-key values
    given by the paper's round numbers, from 1: the integer that ``key`` and ``key_mask`` are read against.
    """
    key = 0
    for input_id, bit_size in zip(cipher.inputs, cipher.inputs_bit_size):
        if input_id.startswith("key"):
            round_number = int(input_id.split("_")[1]) + 1
            key = (key << bit_size) | values_by_round.get(round_number, 0)

    return key


def _parity(value):
    return bin(value).count("1") % 2


@pytest.mark.parametrize("number_of_rounds", [2, 7])
def test_speck64_reproduces_the_quasidifferential_trail_of_beyne_rijmen(number_of_rounds):
    """
    Speck64, Table 6: over the 7-round characteristic, and over its first two rounds, the characteristic is the only
    trail of its weight, none weighs one more, and the trail of Fig. 5 weighs two more, alone, with the key mask
    18000000 on k1 and a positive sign: p ~ 2^-21 + (-1)^(k1 . 18000000) 2^-23 over 7 rounds.
    """
    published = SPECK64_7_ROUNDS_QUASIDIFFERENTIAL
    speck = SpeckBlockCipher(block_bit_size=64, key_bit_size=128, number_of_rounds=number_of_rounds)
    speck = speck.remove_key_schedule()
    fixed_values = fixed_state_differences(speck, published["states"][: number_of_rounds + 1])
    lightest = published["characteristic_weights"][number_of_rounds]
    heaviest = lightest + published["trail_excess_weight"]

    trails = _trails_by_weight(speck, fixed_values, range(lightest, heaviest + 1))

    assert [len(trails[weight]) for weight in range(lightest, heaviest + 1)] == [1, 0, 1]
    assert (_key_masks(trails[lightest][0]), trails[lightest][0]["sign"]) == ({}, 1)
    assert trails[heaviest][0]["sign"] == published["trail_sign"]
    assert _key_masks(trails[heaviest][0]) == _round_key_masks(published["trail_key_masks"], 2)


def test_speck64_trail_has_the_masks_of_fig_5():
    """Speck64, Fig. 5: with the masks of Fig. 5 fixed, the trail of weight 11 over two rounds is still there, alone."""
    published = SPECK64_7_ROUNDS_QUASIDIFFERENTIAL
    speck = SpeckBlockCipher(block_bit_size=64, key_bit_size=128, number_of_rounds=2).remove_key_schedule()
    weight = published["characteristic_weights"][2] + published["trail_excess_weight"]

    # The second round reads the words xor_0_2 (left) and xor_0_4 (right), not the round output, which is only a tap,
    # so the masks after the first round go there.
    mask = published["trail_mask_after_round_1"]
    masks = SatXorQuasidifferentialModel(speck).boundary_masks() + [
        {"component_id": word_id, "bit_positions": range(32), "bit_values": integer_to_bit_list(word, 32, "big")}
        for word_id, word in (("xor_0_2", mask >> 32), ("xor_0_4", mask & 0xFFFFFFFF))
    ]
    trails = _trails_by_weight(
        speck, fixed_state_differences(speck, published["states"][:3]), [weight], fixed_masks=masks
    )[weight]

    assert [_key_masks(trail) for trail in trails] == [_round_key_masks(published["trail_key_masks"], 2)]


def test_speck32_reproduces_the_quasidifferential_trails_of_beyne_rijmen():
    """
    Speck32, Table 7 row i: the 6-round characteristic of weight 13 has two trails of weight 15, with the key masks 0003
    and 0180 on k5 and positive signs, and two of weight 17, one of them with the key mask 0183 on k5.
    """
    published = SPECK32_6_ROUNDS_QUASIDIFFERENTIAL
    speck = SpeckBlockCipher(number_of_rounds=6).remove_key_schedule()
    fixed_values = fixed_state_differences(speck, published["states"])

    trails = _trails_by_weight(speck, fixed_values, list(published["trails_per_weight"]))

    assert {weight: len(found) for weight, found in trails.items()} == published["trails_per_weight"]
    assert _key_masks(trails[published["characteristic_weight"]][0]) == {}
    assert sorted((_key_masks(trail) for trail in trails[15]), key=_by_items) == sorted(
        (_round_key_masks(masks, 2) for masks in published["key_masks_of_weight_15"]), key=_by_items
    )
    assert _round_key_masks(published["key_mask_of_weight_17"], 2) in [_key_masks(trail) for trail in trails[17]]
    assert all(trail["sign"] == published["sign"] for weight in (13, 15) for trail in trails[weight])


@pytest.mark.parametrize("k5", [0x0000, 0x0001, 0x0080, 0x0081], ids=lambda k5: f"k5={k5:#06x}")
def test_speck32_fixed_key_probability_matches_beyne_rijmen(k5):
    """
    Speck32, Table 7 row i: for a key in each of the four classes of (0003 . k5, 0180 . k5), the fixed-key probability
    summed over the trails up to weight 17 is the paper's (1 + (-1)^(0003 . k5) / 4) (1 + (-1)^(0180 . k5) / 4) 2^-13
    up to the one trail of weight 17 the paper leaves out, so it differs from it by exactly 2^-17.
    """
    published = SPECK32_6_ROUNDS_QUASIDIFFERENTIAL
    speck = SpeckBlockCipher(number_of_rounds=6).remove_key_schedule()
    (first,), (second,) = (masks.values() for masks in published["key_masks_of_weight_15"])

    result = SatXorQuasidifferentialModel(speck).estimate_fixed_key_probability(
        max(published["trails_per_weight"]),
        min_weight=published["characteristic_weight"],
        fixed_values=fixed_state_differences(speck, published["states"]),
        key=_key_integer(speck, {5: k5}), solver_name=SOLVER,
    )

    paper = (
        (1 + (-1) ** _parity(first & k5) / 4)
        * (1 + (-1) ** _parity(second & k5) / 4)
        * 2.0 ** -published["characteristic_weight"]
    )
    assert not result["truncated"]
    assert abs(result["estimated_probability"] - paper) == 2.0**-17


def _speck32_8_rounds():
    published = SPECK32_8_ROUNDS_QUASIDIFFERENTIAL
    speck = SpeckBlockCipher(number_of_rounds=8).remove_key_schedule()
    conditions = [(_key_integer(speck, masks), value) for masks, value in published["weak_key_conditions"]]
    span = {(0, 0)}
    for mask, value in conditions:
        span |= {(other ^ mask, other_value ^ value) for other, other_value in span}

    return published, speck, fixed_state_differences(speck, published["states"]), span


def test_speck32_reproduces_the_weak_key_conditions_of_beyne_rijmen():
    """
    Speck32, Table 7 row iii, second characteristic: its trails of weight 27 are its deterministic trails, one for each
    combination of the conditions 0600 . k2 = 0, 1800 . k3 = 1 and 0a00 . k2 = 0, each with the sign that makes the
    probability zero when a condition fails.
    """
    published, speck, fixed_values, span = _speck32_8_rounds()
    weight = published["characteristic_weight"]

    trails = _trails_by_weight(speck, fixed_values, [weight])[weight]

    assert sorted((trail["key_mask"], trail["sign"]) for trail in trails) == sorted(
        (mask, (-1) ** value) for mask, value in span
    )


def test_speck32_weak_key_distribution_matches_beyne_rijmen():
    """
    Speck32, Table 7 row iii, second characteristic: over the keys, the probability is 2^-24 for the 1/8 that meet the
    three conditions and zero for the others, and the key equations of the basis are those conditions.
    """
    published, speck, fixed_values, span = _speck32_8_rounds()

    result = SatXorQuasidifferentialModel(speck).estimate_fixed_key_probability_distribution(
        published["characteristic_weight"], fixed_values=fixed_values, solver_name=SOLVER
    )

    (basis,) = result["bases"]
    equations = {(0, 0)}
    for mask, value in basis["key_equations"]:
        equations |= {(other ^ mask, other_value ^ value) for other, other_value in equations}
    assert equations == span
    assert basis["weak_key_fraction"] == Fraction(1, 8)
    assert result["distribution"] == {0.0: Fraction(7, 8), 2.0 ** -published["weak_key_weight"]: Fraction(1, 8)}


@pytest.mark.parametrize("characteristic", RECTANGLE_3_ROUNDS_QUASIDIFFERENTIAL["characteristics"])
def test_rectangle_reproduces_the_quasidifferential_trails_of_beyne_rijmen(characteristic):
    """
    RECTANGLE, Table 4: over the three rounds where the masks of Table 4 are not zero, each of the two characteristics
    of differential i has exactly two trails of its own weight, itself and the trail of Table 4, with the key mask
    kappa1 = k10,10 + k10,15 + k11,12 + k11,13 and opposite signs for the two characteristics, which are therefore
    incompatible: for every key, one of them has probability zero.
    """
    rectangle = RectangleBlockCipher(number_of_rounds=3).remove_key_schedule()
    states = [rectangle_paper_state(row) for row in characteristic["rows"]]
    weight = characteristic["weight"]

    trails = _trails_by_weight(rectangle, fixed_state_differences(rectangle, states), [weight])[weight]

    # The characteristic and the trail of Table 4: both deterministic, so no trail weighs less.
    kappa1 = {input_id: rectangle_paper_bits(bits) for input_id, bits in
              RECTANGLE_3_ROUNDS_QUASIDIFFERENTIAL["kappa1"].items()}
    assert sorted((trail["sign"], _key_masks(trail)) for trail in trails if not _key_masks(trail)) == [(1, {})]
    assert [(trail["sign"], _key_masks(trail)) for trail in trails if _key_masks(trail)] == [
        (characteristic["trail_sign"], kappa1)
    ]


def test_simon32_reproduces_the_strongest_trail_groups_of_beyne_rijmen():
    """
    Simon32, Table 25: grouped by their round-key masks, the trails of the characteristic of Table 24 give the four
    groups of correlation 2^-21, with the masks 0000, 0400, 4000 and 4400 on k5 and the signs +, -, -, +.
    """
    published = SIMON32_6_ROUNDS_QUASIDIFFERENTIAL
    simon = SimonBlockCipher(number_of_rounds=6).remove_key_schedule()
    states = simon32_states_from_and_differences(published["and_differences"])
    lightest = published["independent_operands_weight"]

    trails = _trails_by_weight(simon, fixed_state_differences(simon, states), [lightest, lightest + 1])

    groups = {}
    for found in trails.values():
        for trail in found:
            if set(_key_masks(trail)) <= {"key_4_5"}:
                mask = trail["key_mask_per_input"]["key_4_5"]
                groups[mask] = groups.get(mask, 0) + trail["sign"] * 2.0 ** -trail["weight"]
    assert groups == {
        mask: sign * 2.0 ** -published["strongest_groups_weight"]
        for mask, sign in zip(published["strongest_groups"][5], published["strongest_groups_signs"])
    }


def test_simon32_average_probability_matches_beyne_rijmen():
    # Beyne and Rijmen, CRYPTO 2022, Appendix E: the 6-round characteristic of Simon32 of Table 24 has average
    # probability 2^-21, not the 2^-23 of independent operands, because both operands of each bitwise-and are rotations
    # of the same word. The trails that account for it carry masks on those operands that cancel where the word is
    # copied, and differ from the characteristic in nothing else: excluding a trail found by the differences and masks
    # of the nonlinear outputs alone would miss them, and give 2^-23.
    published = SIMON32_6_ROUNDS_QUASIDIFFERENTIAL
    simon = SimonBlockCipher(number_of_rounds=6).remove_key_schedule()
    states = simon32_states_from_and_differences(published["and_differences"])
    lightest = published["independent_operands_weight"]

    result = SatXorQuasidifferentialModel(simon).estimate_fixed_key_probability(
        lightest + 2, min_weight=lightest, fixed_values=fixed_state_differences(simon, states), solver_name=SOLVER
    )

    assert not result["truncated"]
    assert result["estimated_probability"] == 2.0 ** -published["average_weight"]


# The same published characteristics through check_xor_differential_key_dependence, which splits the keys by the masks
# of the trails it lists. Its arithmetic is in the shared mixin, so the SAT model is enough to test it.


def _key_dependence_of_published_characteristic(cipher, fixed_values, weight, extra_weight):
    sat = SatXorQuasidifferentialModel(cipher)
    (characteristic,) = sat._characteristics(weight, fixed_values, SOLVER)
    return sat.check_xor_differential_key_dependence(
        characteristic, scope="characteristic", extra_weight=extra_weight, solver_name=SOLVER
    )


def test_speck32_key_classes_of_the_8_round_characteristic_match_beyne_rijmen():
    """
    Speck32, Table 7 row iii, second characteristic: 2^-24 for the 1/8 of the keys that meet the three conditions on
    k2 and k3, and zero for the others.
    """
    published, speck, fixed_values, _ = _speck32_8_rounds()

    checked = _key_dependence_of_published_characteristic(speck, fixed_values, published["characteristic_weight"], 0)

    assert (len(checked["trails"]), checked["dependence"]["key_mask_rank"]) == (8, 3)
    assert checked["dependence"]["distribution"] == {
        0.0: Fraction(7, 8),
        2.0 ** -published["weak_key_weight"]: Fraction(1, 8),
    }


def test_simon32_key_classes_of_the_6_round_characteristic_match_beyne_rijmen():
    """
    Simon32, Table 25: the four groups of correlation 2^-21, with the masks 0000, 0400, 4000 and 4400 on k5 and the
    signs +, -, -, +, add up to (1 - (-1)^(0400 . k5)) (1 - (-1)^(4000 . k5)) 2^-21: 2^-19 for a quarter of the keys
    and zero for the others, 2^-21 on average.
    """
    published = SIMON32_6_ROUNDS_QUASIDIFFERENTIAL
    simon = SimonBlockCipher(number_of_rounds=6).remove_key_schedule()
    states = simon32_states_from_and_differences(published["and_differences"])
    lightest = published["independent_operands_weight"]

    checked = _key_dependence_of_published_characteristic(
        simon, fixed_state_differences(simon, states), lightest, 1
    )

    assert checked["dependence"]["key_mask_rank"] == 2
    assert checked["dependence"]["distribution"] == {
        0.0: Fraction(3, 4),
        2.0 ** -(published["strongest_groups_weight"] - 2): Fraction(1, 4),
    }
    assert checked["dependence"]["average_probability"] == 2.0 ** -published["average_weight"]


def _span(equations):
    """Every sum of the key equations ``(mask, value)``: the equations they imply, the same for any basis of them."""
    span = {(0, 0)}
    for mask, value in equations:
        span |= {(other ^ mask, other_value ^ value) for other, other_value in span}

    return span


def test_aradi_weak_key_classes_of_a_differential_match_beyne_neyt_sajjad():
    """
    Beyne, Neyt and Sajjad, ToSC 2026(3), Example 2: the 2-round differential of ARADI has two characteristics, with
    bases of dimension 1 and 3 whose key equations are the paper's conditions on the master key, through the real key
    schedule, and their weak-key classes overlap into 2^-7 + 2^-9 for 1/8 of the keys, 2^-7 for 3/8 and 0 for 1/2.
    Only the ends of the differential are fixed, so the characteristics are found too.
    """
    published = ARADI_2_ROUNDS_QUASIDIFFERENTIAL
    aradi = AradiBlockCipherSBox(number_of_rounds=2)
    fixed_values = [
        set_fixed_variables(
            INPUT_PLAINTEXT, "equal", range(128), integer_to_bit_list(published["input_difference"], 128, "big")
        ),
        set_fixed_variables(INPUT_KEY, "equal", range(256), (0,) * 256),
    ] + [
        set_fixed_variables(
            component.id, "equal", range(128), integer_to_bit_list(published["output_difference"], 128, "big")
        )
        for component in aradi.components_in_round(1)
        if component.description[0] in ("round_output", "cipher_output") and component.output_bit_size == 128
    ]

    result = SatXorQuasidifferentialModel(aradi).estimate_fixed_key_probability_distribution(
        12, fixed_values=fixed_values, solver_name=SOLVER
    )

    bases = sorted(result["bases"], key=lambda basis: basis["dimension"])
    assert len(bases) == len(published["characteristics"])
    for basis, characteristic in zip(bases, published["characteristics"]):
        conditions = [(aradi_paper_key_mask(bits), value) for bits, value in characteristic["weak_key_conditions"]]
        assert basis["dimension"] == basis["key_rank"] == len(conditions)
        assert basis["probability_in_class"] == 2.0 ** (len(conditions) - characteristic["weight"])
        assert _span(basis["key_equations"]) == _span(conditions)
    assert result["distribution"] == {
        probability: Fraction(*share) for probability, share in published["distribution"].items()
    }


# Exhaustive checks of the clauses of the components against Equation (4) of [BR2022]_: the QDT of the function the
# component computes, from sbox_qdt, which works for any function of n bits to m bits.


def _accepted(clauses, values):
    """Which of the assignments ``values`` (variable -> boolean NumPy array) satisfy every clause."""
    satisfied = np.ones(len(next(iter(values.values()))), dtype=bool)
    for clause in clauses:
        clause_value = np.zeros_like(satisfied)
        for literal in clause.split():
            variable = literal.lstrip("-")
            clause_value |= ~values[variable] if literal.startswith("-") else values[variable]
        satisfied &= clause_value
    return satisfied


def _bits(word, size):
    """The bits of ``word``, a NumPy array of integers, most significant first."""
    return [((word >> (size - 1 - i)) & 1).astype(bool) for i in range(size)]


def _equation_4_transitions(function_values, n, m):
    """{(a, u, b, v): weight} for every non-zero coefficient of the QDT of a function of n bits to m bits."""
    qdt, transitions = sbox_qdt(tuple(function_values), n, m)
    return {(t["a"], t["u"], t["b"], t["v"]): t["weight"] for t in transitions}


@pytest.mark.parametrize("function_values", [(0, 0, 0, 1), (0, 1, 1, 1)], ids=["and", "or"])
def test_and_or_clauses_accept_exactly_the_transitions_of_equation_4(function_values):
    expected = {
        (a >> 1, a & 1, b, u >> 1, u & 1, v, weight)
        for (a, u, b, v), weight in _equation_4_transitions(function_values, 2, 1).items()
    }
    clauses = instantiate_template(cnf_template_from_predicate(7, and_quasidifferential_bit_relation), "abcuvwh")
    points = np.arange(2**7)
    values = dict(zip("abcuvwh", _bits(points, 7)))
    accepted = {tuple(int(bit) for bit in format(int(point), "07b")) for point in points[_accepted(clauses, values)]}

    assert accepted == expected


def test_modadd_clauses_accept_exactly_the_transitions_of_equation_4():
    # A 3-bit addition has a top bit, a middle bit with a carry in and out, and a bottom bit, and its QDT has 6728
    # non-zero coefficients. Every primed and prefix-XOR variable is a XOR of the inputs, so it is computed here and
    # only the weight indicators are searched.
    size = 3
    modadd = ModAdd(0, 0, ["x", "y"], [list(range(size)), list(range(size))], size, None)
    ids = {name: [f"{name}_{i}" for i in range(size)] for name in "abcuvw"}
    variables, clauses = sat_quasidifferential_modadd(modadd, "modadd_", *(ids[name] for name in "abcuvw"))
    weight_ids = [variable for variable in variables if variable.startswith("hw_")]

    points = np.arange(2 ** (6 * size))
    values = {}
    words = {}
    for k, name in enumerate("abcuvw"):
        words[name] = (points >> (size * (5 - k))) & (2**size - 1)
        values.update(zip(ids[name], _bits(words[name], size)))

    def define(prefix, word):
        values.update(zip([f"{prefix}_{modadd.id}_{i}" for i in range(size)], _bits(word, size)))

    a, b, c, u, v, w = (words[name] for name in "abcuvw")
    define("modadd_aprime", b ^ c)
    define("modadd_bprime", a ^ c)
    define("modadd_abcxor", a ^ b ^ c)
    define("modadd_uprime", u ^ w)
    define("modadd_vprime", v ^ w)
    define("modadd_uvwxor", u ^ v ^ w)
    abc, uvw = a ^ b ^ c, u ^ v ^ w
    define("modadd_cprime", abc ^ (abc >> 1))
    prefix = np.zeros_like(points)
    for i in range(1, size):
        prefix ^= (uvw >> (size - i)) & 1
        values[f"modadd_wprime_{modadd.id}_{i}"] = prefix.astype(bool)

    weight = np.full(len(points), -1)
    for indicators in itertools.product((False, True), repeat=len(weight_ids)):
        values.update({weight_id: np.full(len(points), bit) for weight_id, bit in zip(weight_ids, indicators)})
        accepted = _accepted(clauses, values)
        assert (weight[accepted] == -1).all()  # the weight of a transition is unique
        weight[accepted] = sum(indicators)

    expected = _equation_4_transitions([(x >> size) + (x & (2**size - 1)) & (2**size - 1) for x in range(2 ** (2 * size))], 2 * size, size)
    found = {
        (int(a[i]) << size | int(b[i]), int(u[i]) << size | int(v[i]), int(c[i]), int(w[i])): int(weight[i])
        for i in np.nonzero(weight >= 0)[0]
    }
    assert len(expected) == 6728
    assert found == expected


def test_sbox_clauses_accept_exactly_the_transitions_of_equation_4():
    sbox = next(component for component in ToySPN1(number_of_rounds=1).all_components() if component.type == "sbox")
    n = sbox.input_bit_size
    expected = _equation_4_transitions(sbox.description, n, n)
    template, max_weight = sbox_qdt_cnf_template(tuple(sbox.description), n, n)
    names = [f"{word}{i}" for word in "aubv" for i in range(n)] + [f"h{i}" for i in range(max_weight)]
    clauses = instantiate_template(template, names)

    points = np.arange(2 ** len(names))
    values = dict(zip(names, _bits(points, len(names))))
    found = {}
    for point in points[_accepted(clauses, values)]:
        word = int(point) >> max_weight
        indicators = format(int(point) & (2**max_weight - 1), f"0{max_weight}b") if max_weight else ""
        assert indicators == "1" * indicators.count("1") + "0" * indicators.count("0")  # a thermometer
        key = tuple((word >> (n * (3 - k))) & (2**n - 1) for k in range(4))
        assert key not in found
        found[key] = indicators.count("1")

    assert found == expected


def test_sbox_clauses_of_one_differential_accept_exactly_its_transitions():
    sbox = next(component for component in PresentBlockCipher(number_of_rounds=1).all_components() if component.type == "sbox")
    transitions = _equation_4_transitions(sbox.description, 4, 4)
    a, b = 0x1, 0x9
    expected = {(u, v): weight for (a_, u, b_, v), weight in transitions.items() if (a_, b_) == (a, b)}
    template, max_weight = sbox_qdt_cnf_template_for_differential(tuple(sbox.description), 4, 4, a, b)
    names = [f"{word}{i}" for word in "uv" for i in range(4)] + [f"h{i}" for i in range(max_weight)]
    clauses = instantiate_template(template, names)

    points = np.arange(2 ** len(names))
    accepted = points[_accepted(clauses, dict(zip(names, _bits(points, len(names)))))]
    found = {(int(p) >> (max_weight + 4), (int(p) >> max_weight) & 0xF): bin(int(p) & (2**max_weight - 1)).count("1") for p in accepted}

    assert len(accepted) == len(found)
    assert found == expected
    with pytest.raises(ValueError, match="no quasidifferential transition"):
        sbox_qdt_cnf_template_for_differential(tuple(sbox.description), 4, 4, 0x1, 0x0)


# The SAT and SMT models must find the same trails, on ciphers the tests above do not use.


def _trail_signature(model, solution):
    """Every difference and mask of a trail, with its sign."""
    values = solution["components_values"]
    return tuple(sorted((id_, value["value"], value.get("mask")) for id_, value in values.items())), model.compute_trail_sign(solution)


def test_sat_and_smt_find_the_same_simeck32_trails():
    # Simeck32/64 over 4 rounds: the same lowest weight, 6, and for the differential 02000400 -> 0a000400 the same 16
    # trails of weight 6, with their signs, when the masks are left free, so that every solution of the model is
    # compared. (With zero boundary masks the differential has only its characteristic up to weight 9.)
    simeck = SimeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    sat = SatXorQuasidifferentialModel(simeck)
    smt = SmtXorQuasidifferentialModel(simeck)
    assert sat.find_lowest_weight_xor_quasidifferential_trail(solver_name=SOLVER)["total_weight"] == 6.0
    assert smt.find_lowest_weight_xor_quasidifferential_trail(solver_name=Z3_EXT)["total_weight"] == 6.0

    fixed_values = [
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(32), integer_to_bit_list(0x02000400, 32, "big")),
        set_fixed_variables(INPUT_KEY, "equal", range(64), (0,) * 64),
        set_fixed_variables("cipher_output_3_5", "equal", range(32), integer_to_bit_list(0x0A000400, 32, "big")),
    ]
    sat_trails = {
        _trail_signature(sat, trail)
        for trail in sat.find_all_xor_quasidifferential_trails_with_fixed_weight(6, fixed_values=fixed_values, solver_name=SOLVER)
    }
    smt_trails = {
        _trail_signature(smt, trail)
        for trail in smt.find_all_xor_quasidifferential_trails_with_fixed_weight(6, fixed_values=fixed_values, solver_name=Z3_EXT)
    }

    assert len(sat_trails) == 16
    assert sat_trails == smt_trails
    # Every trail but the characteristic carries masks, so the masks are compared, not only the differences.
    assert sum(any(int(mask, 16) for _, _, mask in values if mask) for values, _ in sat_trails) == 15


def _compare_fixed_key_probabilities(cipher, characteristic, extra_weight):
    fixed_values = fixed_state_differences(cipher, characteristic["states"])
    weight = characteristic["weight"]
    results = []
    for key in (0, 1, 0x0123456789ABCDEF):
        sat = SatXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
            weight + extra_weight, min_weight=weight, fixed_values=fixed_values, key=key, solver_name=SOLVER
        )
        smt = SmtXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
            weight + extra_weight, min_weight=weight, fixed_values=fixed_values, key=key, solver_name=Z3_EXT
        )
        assert not sat["truncated"]
        assert not smt["truncated"]
        assert sat["estimated_probability"] == smt["estimated_probability"]
        assert sorted((t["weight"], t["sign"], t["key_mask"]) for t in sat["trails"]) == sorted(
            (t["weight"], t["sign"], t["key_mask"]) for t in smt["trails"]
        )
        results.append(sat)

    return results


def test_sat_and_smt_agree_on_a_skinny64_characteristic():
    skinny = SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=3)
    results = _compare_fixed_key_probabilities(skinny, SKINNY64_3_ROUNDS_CHARACTERISTIC, 2)
    assert [result["estimated_probability"] for result in results] == [2.0**-10] * 3


def test_sat_and_smt_agree_on_a_gift64_characteristic():
    gift = GiftSboxBlockCipher(block_bit_size=64, number_of_rounds=3).remove_key_schedule()
    results = _compare_fixed_key_probabilities(gift, GIFT64_3_ROUNDS_CHARACTERISTIC, 2)
    assert [result["num_trails_found"] for result in results] == [2] * 3
    assert results[0]["estimated_probability"] == 2.0**-13


def _sat_and_smt(cipher):
    """The SAT model with Kissat and the SMT model with Yices, each paired with its solver."""
    return (SatXorQuasidifferentialModel(cipher), SOLVER), (SmtXorQuasidifferentialModel(cipher), YICES_EXT)


def test_sat_and_smt_list_the_same_speck32_differentials():
    # Speck32/64 over three rounds has three differentials of weight at most 3, all of weight 3. Asking for more than
    # that lists them all, so the two models must return the same set whatever order their solvers find them in.
    speck = SpeckBlockCipher(number_of_rounds=3)
    listed = [
        {
            (d["input_difference"], d["output_difference"], d["weight"])
            for d in model.list_xor_differentials(10, max_weight=3, solver_name=solver_name)
        }
        for model, solver_name in _sat_and_smt(speck)
    ]

    assert len(listed[0]) == 3
    assert listed[0] == listed[1]


def test_sat_and_smt_agree_on_the_key_dependence_of_a_simeck32_differential():
    # Simeck32/64 over six rounds: 0x00100028 -> 0x00780020 has one characteristic of weight 12, found from its two
    # ends alone, and its trails up to weight 16 carry key masks of rank 6, which split the keys over nine
    # probabilities. Every key class has to come out the same from both models.
    simeck = SimeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=6)
    records = [
        model.find_key_independent_xor_differential(
            candidates=[(0x00100028, 0x00780020)], extra_weight=4, solver_name=solver_name
        )["candidates"][0]
        for model, solver_name in _sat_and_smt(simeck)
    ]

    for record in records:
        assert (record["weight"], record["window"], record["characteristics"]) == (12, [12, 16], 1)
        assert (record["key_independent"], record["truncated"]) == (False, False)
        assert record["dependence"]["key_mask_rank"] == 6
        assert len(record["dependence"]["distribution"]) == 9
    assert records[0]["dependence"]["distribution"] == records[1]["dependence"]["distribution"]
    assert records[0]["dependence"]["average_probability"] == records[1]["dependence"]["average_probability"]
