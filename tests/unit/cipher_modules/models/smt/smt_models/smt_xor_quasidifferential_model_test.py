
import io
from collections import Counter
from contextlib import redirect_stdout
from fractions import Fraction

import numpy as np
import pytest

from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import (
    SmtXorQuasidifferentialModel,
)
from claasp.cipher_modules.models.sat.utils.utils import SolverCutOff
from claasp.cipher_modules.models.smt.solvers import YICES_EXT, Z3_EXT
from claasp.cipher_modules.models.smt.utils import constants
from claasp.cipher_modules.models.smt.utils import utils as smt_utils
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.aradi_block_cipher_sbox import AradiBlockCipherSBox
from claasp.ciphers.block_ciphers.des_block_cipher import DESBlockCipher
from claasp.ciphers.block_ciphers.gift_sbox_block_cipher import GiftSboxBlockCipher
from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.toys.heys_block_cipher import HeysBlockCipher
from claasp.ciphers.toys.toyspn1 import ToySPN1
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT, UNKNOWN, XOR_QUASIDIFFERENTIAL
from published_results import (
    ARADI_2_ROUNDS_QUASIDIFFERENTIAL,
    RECTANGLE_3_ROUNDS_QUASIDIFFERENTIAL,
    SIMON32_6_ROUNDS_QUASIDIFFERENTIAL,
    SPECK32_6_ROUNDS_QUASIDIFFERENTIAL,
    SPECK32_8_ROUNDS_QUASIDIFFERENTIAL,
    SPECK64_7_ROUNDS_QUASIDIFFERENTIAL,
    aradi_paper_key_mask,
    fixed_state_differences,
    rectangle_paper_bits,
    rectangle_paper_state,
    simon32_states_from_and_differences,
)


def test_find_lowest_weight_xor_quasidifferential_trail_on_rectangle():
    rectangle = RectangleBlockCipher(number_of_rounds=1)
    smt = SmtXorQuasidifferentialModel(rectangle)
    plaintext = set_fixed_variables(INPUT_PLAINTEXT, "not_equal", range(64), (0,) * 64)
    trail = smt.find_lowest_weight_xor_quasidifferential_trail(fixed_values=[plaintext])
    assert trail["total_weight"] == 0.0


def test_find_one_xor_quasidifferential_trail_on_simon():
    simon = SimonBlockCipher(number_of_rounds=1)
    smt = SmtXorQuasidifferentialModel(simon)
    solution = smt.find_one_xor_quasidifferential_trail()
    assert str(solution["cipher"]) == "simon_p32_k64_o32_r1"
    assert solution["solver_name"] == Z3_EXT
    assert solution["components_values"]["and_0_4"]["weight"] == solution["total_weight"]


def test_compute_trail_sign():
    speck = SpeckBlockCipher(number_of_rounds=6)
    smt = SmtXorQuasidifferentialModel(speck)
    trail = smt.find_one_xor_quasidifferential_trail_with_fixed_weight(
        13, fixed_values=_speck_six_round_characteristic(), fixed_masks=smt.boundary_masks()
    )
    assert trail["total_weight"] == 13.0
    assert smt.compute_trail_sign(trail) == 1


def test_estimate_fixed_key_probability():
    speck = SpeckBlockCipher(number_of_rounds=6)
    smt = SmtXorQuasidifferentialModel(speck)
    fixed_masks = [
        {"component_id": INPUT_PLAINTEXT, "bit_positions": range(32), "bit_values": [0] * 32},
        {"component_id": INPUT_KEY, "bit_positions": range(64), "bit_values": [0] * 64},
        {"component_id": "cipher_output_5_12", "bit_positions": range(32), "bit_values": [0] * 32},
    ]
    result = smt.estimate_fixed_key_probability(
        max_weight=13,
        min_weight=13,
        fixed_values=_speck_six_round_characteristic(),
        fixed_masks=fixed_masks,
        solver_name=YICES_EXT,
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
    smt = SmtXorQuasidifferentialModel(speck)
    variables, constraints = smt._fork_constraints()

    forks = [wire for wire, consumers in smt._wire_consumers.items() if len(consumers) > 1]

    assert len(forks) == 96
    assert len(constraints) == 96
    assert len(variables) == 256
    assert constraints[0].startswith("(assert (= qdt_")
    assert " (xor " in constraints[0]


def test_forked_wires_use_one_mask_variable_per_consumer():
    speck = SpeckBlockCipher(number_of_rounds=2)
    smt = SmtXorQuasidifferentialModel(speck)

    modadd = speck.component_from_id("modadd_0_1")
    mask_ids = smt._qdt_input_bit_ids(modadd)

    assert any(mask_id.endswith("_to_modadd_0_1") for mask_id in mask_ids)
    assert all("_to_" not in mask_id or "_to_modadd_0_1" in mask_id for mask_id in mask_ids)


def test_each_read_of_a_wire_gets_its_own_branch():
    # DES's expansion feeds 16 bits of permutation_0_0 into BOTH halves of
    # xor_0_7. Keying a branch by consumer id alone would give the two reads
    # one name, and the fork assertion would then XOR it with itself, where
    # it cancels -- the branch would drop out of the source relation.
    des = DESBlockCipher(number_of_rounds=1)
    smt = SmtXorQuasidifferentialModel(des)

    xor = des.component_from_id("xor_0_7")
    mask_ids = smt._qdt_input_bit_ids(xor)

    assert len(mask_ids) == len(set(mask_ids))

    doubly_read = [
        wire
        for wire, consumers in smt._wire_consumers.items()
        if [consumer for consumer, _ in consumers].count("xor_0_7") > 1
    ]
    assert doubly_read

    source_id, position = doubly_read[0]
    _, constraints = smt._fork_constraints()
    assertion = next(c for c in constraints if c.startswith(f"(assert (= qdt_{source_id}_{position} "))
    branches = [token for token in assertion.split() if "_to_" in token]

    assert len(branches) == len(set(branches))


def test_masks_of_unread_cipher_input_bits_are_zero():
    # Half of Speck's key is never read at two rounds. Those mask variables
    # are otherwise free, yet _qdt_get_operands puts them in every blocking
    # clause, so each assignment would count as a distinct trail.
    speck = SpeckBlockCipher(number_of_rounds=2)
    smt = SmtXorQuasidifferentialModel(speck)

    constraints = smt._unread_input_mask_constraints()

    assert len(constraints) == 32
    assert all(c.startswith("(assert (not qdt_key_") for c in constraints)


def test_masks_of_terminal_output_taps_are_zero():
    # A round-output tap exposes a wire without consuming it, so it is not a
    # coordinate of the function the trail describes. Left free, its fork
    # branch lets the solver dump mask into the tap and decouple the rounds.
    # The cipher output is excluded: its bits ARE output coordinates.
    speck = SpeckBlockCipher(number_of_rounds=2)
    smt = SmtXorQuasidifferentialModel(speck)

    constraints = smt._terminal_tap_mask_constraints()
    tapped = {c.split("qdt_")[1].rsplit("_", 1)[0] for c in constraints}

    assert "intermediate_output_0_6" in tapped
    assert not any("cipher_output" in c for c in constraints)


def test_sbox_with_a_non_power_of_two_qdt_is_refused():
    # The weight of a transition is -log2|coefficient| and the model encodes
    # it as an integer, so a coefficient of 3/8 would be silently recorded as
    # weight 1. The differential models already refuse such an S-box through
    # check_table_feasibility; this is the QDT-side counterpart.
    smt = SmtXorQuasidifferentialModel(HeysBlockCipher(number_of_rounds=1))

    with pytest.raises(ValueError, match="not a power of two"):
        smt.build_xor_quasidifferential_trail_model(weight=2)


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
    smt = SmtXorQuasidifferentialModel(gift)

    result = smt.estimate_fixed_key_probability(
        min_weight=14, max_weight=14, fixed_values=fixed_values, key=0, solver_name=Z3_EXT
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
    smt = SmtXorQuasidifferentialModel(speck)

    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(16), (0,) * 16),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(8), integer_to_bit_list(0x01, 8, "big")),
        set_fixed_variables("cipher_output_0_6", "equal", range(8), integer_to_bit_list(0x19, 8, "big")),
    ]

    smt.build_xor_quasidifferential_trail_model(weight=weight, fixed_variables=fixed_values)
    if smt._counter == smt._sequential_counter:
        smt._sequential_counter_greater_or_equal(weight, "dummy_hw_1")

    masks = [
        {"component_id": INPUT_PLAINTEXT, "bit_positions": range(8),
         "bit_values": integer_to_bit_list(input_mask, 8, "big")},
        {"component_id": "cipher_output_0_6", "bit_positions": range(8),
         "bit_values": integer_to_bit_list(output_mask, 8, "big")},
    ]
    extra = smt._build_fixed_mask_constraints(masks)
    smt._model_constraints = (
        smt._model_constraints[: -len(constants.MODEL_SUFFIX)] + extra + constants.MODEL_SUFFIX
    )

    return smt.solve(XOR_QUASIDIFFERENTIAL, solver_name=Z3_EXT)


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
        return SmtXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
            max_weight=16, min_weight=12,
            fixed_values=fixed_values, fixed_masks=boundary_masks, key=key, solver_name=YICES_EXT,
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
    smt = SmtXorQuasidifferentialModel(cipher)

    solutions = [
        solution
        for weight in (12, 14)
        for solution in smt._solutions_at_weight(weight, fixed_values, boundary_masks, Z3_EXT, None, None)[0]
    ]
    assert len(solutions) == 3

    forwards = [smt.compute_trail_sign(solution) for solution in solutions]
    backwards = [smt.compute_trail_sign(solution) for solution in reversed(solutions)]

    assert forwards == list(reversed(backwards))
    assert len(set(forwards)) > 1        # otherwise the check proves nothing
    assert all(solution["qdt_variable_assignment"] for solution in solutions)


def test_weights_the_sequential_counter_cannot_express():
    # _sequential_counter_greater_or_equal rewrites "at least w" as "at most
    # n - w", so w == n collapses its inner dimension and it raises
    # IndexError. On 8-bit Speck at one round n is 4, so the crash sits right
    # inside the range a caller would naturally ask for.
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
    smt = SmtXorQuasidifferentialModel(speck)

    smt.build_xor_quasidifferential_trail_model(weight=1)
    indicators = len([v for v in smt._variables_list if v.startswith("hw_")])
    assert indicators == 4

    assert smt.find_one_xor_quasidifferential_trail_with_fixed_weight(indicators - 1)["total_weight"] == 3.0

    for weight in (indicators, indicators + 1, indicators + 3):
        assert smt.find_one_xor_quasidifferential_trail_with_fixed_weight(weight)["total_weight"] is None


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

    smt = SmtXorQuasidifferentialModel(toyspn)
    smt.build_xor_quasidifferential_trail_model()
    indicators = len([v for v in smt._variables_list if v.startswith("hw_")])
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
    result = SmtXorQuasidifferentialModel(toyspn).estimate_fixed_key_probability(
        max_weight=indicators, min_weight=0,
        fixed_values=fixed_values, fixed_masks=boundary_masks, key=0,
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

    bounded = SmtXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
        max_weight=16, min_weight=12,
        fixed_values=fixed_values, fixed_masks=boundary_masks, key=0,
        max_trails_per_weight=1, solver_name=YICES_EXT,
    )
    assert bounded["truncated"] is True
    assert bounded["truncated_weights"] == [12, 14, 16]
    assert bounded["num_trails"] == 3              # one of the two at weight 14 is missing
    assert bounded["estimated_probability"] != exact

    # timeout_per_weight=0 stops after the first trail of each weight too,
    # which makes the time-based bound checkable without a slow test.
    timed = SmtXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
        max_weight=16, min_weight=12,
        fixed_values=fixed_values, fixed_masks=boundary_masks, key=0,
        timeout_per_weight=0, solver_name=YICES_EXT,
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
    exhaustive = SmtXorQuasidifferentialModel(speck).estimate_fixed_key_probability(
        max_weight=13, min_weight=13,
        fixed_values=_speck_six_round_characteristic(), fixed_masks=fixed_masks, solver_name=YICES_EXT,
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
    smt = SmtXorQuasidifferentialModel(rectangle)
    assert smt.sbox_differences == {}

    smt.build_xor_quasidifferential_trail_model(fixed_variables=fixed_values)

    sboxes = [component.id for component in rectangle.all_components() if component.type == "sbox"]
    assert len(sboxes) == 48
    assert sorted(smt.sbox_differences) == sorted(sboxes)


def test_sbox_constraints_are_restricted_to_the_derived_differences():
    rectangle, fixed_values = _rectangle_three_round_key_alternating()
    sbox = next(component for component in rectangle.all_components() if component.type == "sbox")

    unrestricted = SmtXorQuasidifferentialModel(rectangle)
    _, before = sbox.smt_xor_quasidifferential_propagation_constraints(unrestricted)

    restricted = SmtXorQuasidifferentialModel(rectangle)
    restricted.build_xor_quasidifferential_trail_model(fixed_variables=fixed_values)
    _, after = sbox.smt_xor_quasidifferential_propagation_constraints(restricted)

    assert before[0].count("(and ") == 10885
    assert after[0].count("(and ") < before[0].count("(and ")


def test_averaged_probability_agrees_with_the_differential_model():
    """Theorem 4.3: averaging over keys leaves only the zero-key-mask trail, so
    the quasidifferential model must reproduce the characteristic weight that
    the differential model reports, by a completely separate route."""
    rectangle, fixed_values = _rectangle_three_round_key_alternating()
    weight = SmtXorDifferentialModel(rectangle).find_one_xor_differential_trail(
        fixed_values=fixed_values
    )["total_weight"]
    assert weight == 15.0

    smt = SmtXorQuasidifferentialModel(rectangle)
    average = smt.estimate_fixed_key_probability(
        min_weight=15, max_weight=17, fixed_values=fixed_values, fixed_masks=smt.boundary_masks(),
        solver_name=YICES_EXT,
    )

    assert not average["truncated"]
    assert average["num_trails"] == 1
    assert average["estimated_probability"] == 2.0**-15


def test_fixed_key_probability_on_a_key_alternating_cipher():
    """For one key nothing cancels, so the extra weight-17 trail counts too and
    the answer differs from the average."""
    rectangle, fixed_values = _rectangle_three_round_key_alternating()
    smt = SmtXorQuasidifferentialModel(rectangle)

    result = smt.estimate_fixed_key_probability(
        min_weight=15, max_weight=17, fixed_values=fixed_values,
        fixed_masks=smt.boundary_masks(), key=0, solver_name=YICES_EXT,
    )

    assert not result["truncated"]
    assert result["num_trails"] == 2
    assert result["estimated_probability"] == 2.0**-15 + 2.0**-17


def _speck8_one_round():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
    return speck, SmtXorQuasidifferentialModel(speck)


def test_find_one_trail_honours_fixed_masks():
    _, smt = _speck8_one_round()
    trail = smt.find_one_xor_quasidifferential_trail(fixed_masks=smt.boundary_masks())
    assert int(trail["components_values"][INPUT_PLAINTEXT]["mask"], 16) == 0
    assert int(trail["components_values"]["cipher_output_0_6"]["mask"], 16) == 0


def test_find_all_trails_at_a_weight_honour_fixed_masks():
    _, smt = _speck8_one_round()
    assert len(smt.find_all_xor_quasidifferential_trails_with_fixed_weight(0)) == 96
    assert len(
        smt.find_all_xor_quasidifferential_trails_with_fixed_weight(0, fixed_masks=smt.boundary_masks())
    ) == 3


def test_find_all_trails_up_to_a_weight_pass_fixed_masks_through():
    _, smt = _speck8_one_round()
    assert len(smt.find_all_xor_quasidifferential_trails_with_weight_at_most(0)) == 96
    assert len(
        smt.find_all_xor_quasidifferential_trails_with_weight_at_most(0, fixed_masks=smt.boundary_masks())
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
        model = SmtXorQuasidifferentialModel(cipher)
        masks = [
            {"component_id": name, "bit_positions": range(2),
             "bit_values": integer_to_bit_list(value, 2, "big")}
            for name, value in ((INPUT_PLAINTEXT, 1), (output, target_mask))
        ]
        result = model.find_one_xor_quasidifferential_trail_with_fixed_weight(
            0, fixed_values=differences, fixed_masks=masks, solver_name=Z3_EXT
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
    result=SmtXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
        min_weight=0,max_weight=0,fixed_values=fixed,fixed_masks=masks,key=0)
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
            SmtXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
                8, min_weight=8, fixed_values=fixed_values, use_trail_basis=use_trail_basis, solver_name=YICES_EXT
            )
            for use_trail_basis in (False, True)
        )
    assert "deterministic trails" in output.getvalue()
    assert listed["estimated_probability"] == with_basis["estimated_probability"] == 2.0**-6

    # no characteristic of weight 7: a proved answer, with probability 0 for every key
    smt = SmtXorQuasidifferentialModel(cipher)
    basis = smt.find_deterministic_xor_quasidifferential_trail_basis(7, fixed_values=fixed_values)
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
    result = SmtXorQuasidifferentialModel(cipher).estimate_fixed_key_probability_distribution(
        8, fixed_values=fixed_values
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
        SmtXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
            12, fixed_values=fixed_values, key=0, use_trail_basis=use_trail_basis, solver_name=YICES_EXT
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


# Search for a differential whose probability is the same for every key: key_dependence_of_quasidifferential_trails
# splits the keys by the masks of a set of trails, check_xor_differential_key_dependence does that for the trails of a
# whole differential -- every characteristic joining its two ends -- or of one characteristic alone,
# list_xor_differentials enumerates candidates, and find_key_independent_xor_differential searches.


def _toyspn1_characteristic(number_of_rounds, delta_in, delta_out, weight, solver_name=Z3_EXT):
    """The first characteristic of that weight joining those ends, with the key difference zero."""
    cipher = ToySPN1(number_of_rounds=number_of_rounds)
    smt = SmtXorQuasidifferentialModel(cipher)
    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(6), (0,) * 6),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(6), integer_to_bit_list(delta_in, 6, "big")),
        set_fixed_variables(
            f"cipher_output_{number_of_rounds - 1}_6", "equal", range(6), integer_to_bit_list(delta_out, 6, "big")
        ),
    ]
    return cipher, smt, smt._characteristics(weight, fixed_values, solver_name)[0]


def _counted_distribution(cipher, delta_in, delta_out):
    """The distribution {probability: share of keys} of a 6-bit ToySPN1 differential, counted over every key."""
    counts = Counter(_hits_per_key(cipher, delta_in, delta_out))
    return {hits / 64: Fraction(count, 64) for hits, count in counts.items()}


def test_key_dependence_splits_the_keys_by_the_rank_of_the_masks():
    # Two trails of weight 7, one of them reading k0 + k1: the masks have rank 1, so two key classes.
    # In one the trails add up to 2^-6 and in the other they cancel, while the average over the keys
    # stays 2^-7 -- the number the ordinary differential model reports, and the one that hides the
    # dependence. Pure arithmetic, no solver involved.
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))
    trails = [{"sign": 1, "weight": 7, "key_mask": 0}, {"sign": 1, "weight": 7, "key_mask": 0b11}]

    dependence = smt.key_dependence_of_quasidifferential_trails(trails)

    assert (dependence["key_bits"], dependence["key_mask_rank"]) == ([4, 5], 1)
    assert dependence["distribution"] == {0.0: Fraction(1, 2), 2.0**-6: Fraction(1, 2)}
    assert dependence["average_probability"] == 2.0**-7
    assert dependence["key_dependent"] is True

    # Flipping the sign of the masked trail swaps the two classes and leaves the distribution.
    trails[1]["sign"] = -1
    assert smt.key_dependence_of_quasidifferential_trails(trails)["distribution"] == dependence["distribution"]

    # With no masked trail left there is one class, and the key cannot change the probability.
    unmasked = smt.key_dependence_of_quasidifferential_trails(trails[:1])
    assert (unmasked["key_mask"], unmasked["key_dependent"]) == (0, False)


def test_key_dependence_is_negative_when_the_masked_trails_cancel_for_every_key():
    # Key bits are read and still the probability is the same for every key: the two masked trails
    # carry the same mask with opposite signs, so they cancel in both classes and only the unmasked
    # trail is left. This is the second way to a positive verdict, and the reason the verdict cannot
    # be read off "key_mask" alone.
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))
    trails = [
        {"sign": 1, "weight": 6, "key_mask": 0},
        {"sign": 1, "weight": 7, "key_mask": 0b11},
        {"sign": -1, "weight": 7, "key_mask": 0b11},
    ]

    dependence = smt.key_dependence_of_quasidifferential_trails(trails)

    assert dependence["key_mask"] == 0b11
    assert dependence["key_mask_rank"] == 1
    assert dependence["distribution"] == {2.0**-6: Fraction(1, 1)}
    assert dependence["key_dependent"] is False


def test_key_dependence_gives_up_above_the_rank_bound_without_deciding():
    # The distribution costs 2^rank sums, so above the bound it is not computed. What is decided is
    # nothing at all: "key_dependent" is None, not False, and the rank is still reported so that a
    # caller can raise the bound knowingly.
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))
    trails = [{"sign": 1, "weight": 7, "key_mask": mask} for mask in (0b001, 0b010, 0b100)]

    dependence = smt.key_dependence_of_quasidifferential_trails(trails, max_key_mask_rank=2)

    assert dependence["key_mask_rank"] == 3
    assert dependence["distribution"] is None
    assert dependence["key_dependent"] is None
    assert dependence["average_probability"] == 0.0

    # Raising the bound by one decides it.
    assert smt.key_dependence_of_quasidifferential_trails(trails, max_key_mask_rank=3)["key_dependent"] is True


def test_key_dependence_refuses_what_it_cannot_sum():
    # A differential with no trail has no probability to split, and every sum here scales a trail by
    # a power of two, so a non-integer weight would be answered with a wrong number instead of a
    # refusal.
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))

    with pytest.raises(ValueError):
        smt.key_dependence_of_quasidifferential_trails([])

    with pytest.raises(ValueError):
        smt.key_dependence_of_quasidifferential_trails([{"sign": 1, "weight": 7.5, "key_mask": 0}])


def test_check_xor_differential_key_dependence_on_one_characteristic():
    # scope="characteristic" decides about one characteristic and nothing else. 0x09 -> 0x29 over two
    # rounds has four of weight 8 and this is one of them: its eight trails are its deterministic ones,
    # and their key masks split the keys into eight classes: in one of them they add up to 2^-5, in the
    # other seven they cancel exactly. The average is 2^-8, which is what the ordinary differential
    # model reports for the characteristic.
    _, smt, characteristic = _toyspn1_characteristic(2, 0x09, 0x29, 8)

    checked = smt.check_xor_differential_key_dependence(characteristic, scope="characteristic")

    assert checked["key_independent"] is False
    assert checked["impossible"] is False
    assert checked["probability"] is None
    assert checked["verdict"] == "the probability DEPENDS on the key"
    assert (checked["scope"], checked["characteristics"]) == ("characteristic", 1)
    assert (checked["weight"], checked["window"], checked["truncated"]) == (8, [8, 8], False)
    assert len(checked["trails"]) == 8
    assert checked["dependence"]["key_mask_rank"] == 3
    assert checked["dependence"]["distribution"] == {0.0: Fraction(7, 8), 2.0**-5: Fraction(1, 8)}
    assert checked["dependence"]["average_probability"] == 2.0**-8


def test_check_xor_differential_key_dependence_covers_every_characteristic_of_the_differential():
    # The default scope decides about the DIFFERENTIAL, whose probability is the sum over all four
    # characteristics joining 0x09 to 0x29: all four are enumerated and their 32 trails are split over
    # the key classes together. A verdict read off one of them would be about a smaller object -- over
    # one characteristic the masks have rank 3 and the distribution takes two values, over the cluster
    # rank 5 and four values -- and would carry over to the differential in neither direction, since a
    # masked trail of one characteristic can cancel a masked trail of another.
    #
    # The cross-check is estimate_fixed_key_probability_distribution, which reaches the same
    # distribution by the other route: one basis of deterministic trails per characteristic, weak-key
    # classes combined. Counting over all 64 keys and plaintexts gives it too.
    cipher, smt, characteristic = _toyspn1_characteristic(2, 0x09, 0x29, 8)

    checked = smt.check_xor_differential_key_dependence(characteristic, solver_name=YICES_EXT)

    assert (checked["scope"], checked["characteristics"]) == ("differential", 4)
    assert len(checked["trails"]) == 32
    assert checked["dependence"]["key_mask_rank"] == 5
    assert checked["key_independent"] is False
    assert (checked["truncated"], checked["truncated_characteristics"]) == (False, False)

    combined = smt.estimate_fixed_key_probability_distribution(
        8, fixed_values=smt._pinned_endpoints(characteristic), solver_name=YICES_EXT
    )
    assert len(combined["bases"]) == 4
    assert checked["dependence"]["distribution"] == combined["distribution"]
    assert checked["dependence"]["distribution"] == _counted_distribution(cipher, 0x09, 0x29)

    # max_characteristics cuts the cluster the way max_trails_per_weight cuts a weight, and says so:
    # the trails of the characteristics left out are missing, which leaves a positive verdict partial.
    cut = smt.check_xor_differential_key_dependence(characteristic, max_characteristics=2, solver_name=YICES_EXT)

    assert (cut["characteristics"], cut["truncated_characteristics"], cut["truncated"]) == (2, True, True)
    assert len(cut["trails"]) == 16


def _trail_records(checked):
    return sorted((trail["weight"], trail["sign"], trail["key_mask"]) for trail in checked["trails"])


def test_check_xor_differential_key_dependence_does_not_rest_on_the_lightest_characteristic():
    # 0x04 -> 0x14 over three rounds is joined by characteristics of weight 6 and 8. Starting from the
    # weight-8 one, the weight-6 one must still be listed from its own weight: from 8 on, its trails of
    # weight 6 and 7 would be missing. Both starts cover the weights 6 to 8, so they must find the same trails.
    _, smt, characteristic = _toyspn1_characteristic(3, 0x04, 0x14, 8, YICES_EXT)
    ends = smt._pinned_endpoints(characteristic)
    by_weight = {c["total_weight"]: c for c in smt._characteristics(8, ends, YICES_EXT)}
    assert sorted(by_weight) == [6.0, 8.0]

    from_heavier = smt.check_xor_differential_key_dependence(by_weight[8.0], solver_name=YICES_EXT)
    from_lightest = smt.check_xor_differential_key_dependence(by_weight[6.0], extra_weight=2, solver_name=YICES_EXT)

    assert {weight for weight, _, _ in _trail_records(from_lightest)} == {6.0, 7.0, 8.0}
    assert _trail_records(from_heavier) == _trail_records(from_lightest)
    assert from_heavier["dependence"]["distribution"] == from_lightest["dependence"]["distribution"]
    assert from_heavier["window"] == from_lightest["window"] == [6, 8]


def test_check_xor_differential_key_dependence_agrees_with_the_trail_basis():
    # One characteristic through the other path: find_deterministic_xor_quasidifferential_trail_basis
    # spans the same eight deterministic trails and reports the weak-key class directly. The two
    # computations are independent -- one sums over the key classes, the other solves for a basis --
    # and have to agree on which share of the keys gets which probability.
    _, smt, characteristic = _toyspn1_characteristic(2, 0x09, 0x29, 8)

    checked = smt.check_xor_differential_key_dependence(characteristic, scope="characteristic")
    basis = smt._basis_of(characteristic, smt.boundary_masks(), Z3_EXT)

    assert basis["weak_key_fraction"] == Fraction(1, 8)
    assert basis["probability_in_class"] == 2.0**-5
    assert checked["dependence"]["distribution"][basis["probability_in_class"]] == basis["weak_key_fraction"]


def test_a_probability_of_zero_for_every_key_is_an_impossible_differential_and_not_a_find(monkeypatch):
    # Trails that cancel in every key class leave a probability of 0 for every key. That is constant in
    # the key and still no distinguisher: it is an impossible differential, so it is reported apart in
    # "impossible" and the search does not return it as found. Two trails of the same weight with
    # opposite signs are enough to show it, so the enumeration is replaced and no solver runs here.
    _, smt, characteristic = _toyspn1_characteristic(2, 0x09, 0x29, 8)
    cancelling = {
        "trails": [
            {"sign": 1, "weight": 8, "key_mask": 0, "key_mask_per_input": {}, "correlation": 2.0**-8},
            {"sign": -1, "weight": 8, "key_mask": 0, "key_mask_per_input": {}, "correlation": -(2.0**-8)},
        ],
        "truncated": False,
    }
    monkeypatch.setattr(
        SmtXorQuasidifferentialModel, "estimate_fixed_key_probability", lambda *args, **kwargs: cancelling
    )

    checked = smt.check_xor_differential_key_dependence(characteristic, scope="characteristic")

    assert checked["impossible"] is True
    assert checked["key_independent"] is True
    assert checked["probability"] == 0.0
    assert checked["verdict"].startswith("the probability is 0 for every key")
    assert checked["dependence"]["distribution"] == {0.0: Fraction(1, 1)}

    result = smt.find_key_independent_xor_differential(candidates=[(0x09, 0x29, 8)], scope="characteristic")

    assert (result["found"], result["differential"]) == (False, None)
    assert len(result["impossible_differentials"]) == 1
    # The trails of an impossible differential are kept, unlike those of a rejected candidate: they
    # are what shows the cancellation.
    assert len(result["impossible_differentials"][0]["trails"]) == 2


def test_list_xor_differentials_returns_distinct_ends_by_increasing_weight():
    # One round of ToySPN1 activates a single 3-bit S-box, whose best transition has probability
    # 2^-2, so the lightest differentials weigh 2 and there are plenty of them. Which ones the solver
    # picks is its own business; that they have distinct ends and come by increasing weight is not.
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))

    differentials = smt.list_xor_differentials(3)

    assert [differential["weight"] for differential in differentials] == [2, 2, 2]
    assert len({(d["input_difference"], d["output_difference"]) for d in differentials}) == 3
    assert [d["characteristic"]["total_weight"] for d in differentials] == [2.0, 2.0, 2.0]

    # min_weight starts the enumeration higher up, where the lightest differentials are of no
    # interest, and the weights still come out sorted.
    heavier = smt.list_xor_differentials(2, min_weight=3)
    assert [differential["weight"] for differential in heavier] == sorted(d["weight"] for d in heavier)
    assert min(differential["weight"] for differential in heavier) >= 3


def test_find_key_independent_xor_differential_stops_at_the_first_independent_one():
    # One round of ToySPN1 adds the key before its only S-box layer, so the key cannot change the
    # probability of a differential and the first candidate is already independent. With the
    # plaintext mask pinned to zero the XOR with the key can only pass a zero mask to the S-box, so
    # the characteristic is the only trail.
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))

    result = smt.find_key_independent_xor_differential(max_candidates=4, solver_name=YICES_EXT)

    assert (result["found"], result["candidates_tried"]) == (True, 1)
    assert result["impossible_differentials"] == []
    differential = result["differential"]
    assert (differential["weight"], differential["verdict"]) == (2, "no trail reads a key bit")
    assert (differential["impossible"], differential["probability"]) == (False, 2.0**-2)
    # One round joins those two ends by a single characteristic, so the differential and the
    # characteristic are the same object here.
    assert differential["characteristics"] == 1
    assert len(differential["trails"]) == 1
    assert differential["dependence"]["distribution"] == {2.0**-2: Fraction(1, 1)}

    # The verdict is what counting says: every one of the 64 keys gives that differential the same
    # probability.
    delta_in = int(differential["input_difference"], 16)
    delta_out = int(differential["output_difference"], 16)
    assert _counted_distribution(ToySPN1(number_of_rounds=1), delta_in, delta_out) == {2.0**-2: Fraction(1, 1)}


def test_find_key_independent_xor_differential_reports_the_candidates_it_sampled():
    # Ends found elsewhere are checked in the order they are given, which is what "candidates" is
    # for. A search that samples only the key-dependent 0x09 -> 0x29 comes back empty-handed, and
    # that negative is about the one differential it sampled, not about the cipher. The trails of a
    # rejected candidate are dropped: there is one long list of them per candidate on a real cipher.
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))

    result = smt.find_key_independent_xor_differential(candidates=[(0x09, 0x29, 8)])

    assert (result["found"], result["differential"], result["candidates_tried"]) == (False, None, 1)
    assert result["impossible_differentials"] == []
    rejected = result["candidates"][0]
    assert (rejected["input_difference"], rejected["output_difference"]) == ("0x09", "0x29")
    assert rejected["verdict"] == "the probability DEPENDS on the key"
    # The whole cluster was checked, not just the characteristic the ends were resolved to.
    assert rejected["characteristics"] == 4
    assert rejected["trails"] == []


def test_find_key_independent_xor_differential_prefilters_on_one_characteristic():
    # prefilter pays for the cluster only where it can still end the search: a candidate whose own
    # characteristic comes out key-dependent is dropped after one trail enumeration, which is what the
    # record says -- scope "characteristic" and one characteristic, 8 trails' worth of work instead of
    # 32. Nothing is ever reported from a single characteristic, so a positive is still re-checked over
    # the differential, as the one-round search shows.
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))

    result = smt.find_key_independent_xor_differential(candidates=[(0x09, 0x29, 8)], prefilter=True)

    assert result["found"] is False
    assert (result["candidates"][0]["scope"], result["candidates"][0]["characteristics"]) == ("characteristic", 1)

    one_round = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))

    found = one_round.find_key_independent_xor_differential(max_candidates=2, prefilter=True)

    assert found["found"] is True
    assert found["differential"]["scope"] == "differential"


# The verdicts that decide nothing must never be reported as a find, and the candidates that cannot be checked are
# skipped.


def test_a_rank_above_the_bound_decides_nothing():
    # The eight trails of one characteristic of 0x09 -> 0x29 have key masks of rank 3. With the bound at 0 the
    # distribution is not computed, so the verdict is None, not False, and the search does not report it as found.
    _, smt, characteristic = _toyspn1_characteristic(2, 0x09, 0x29, 8)

    checked = smt.check_xor_differential_key_dependence(characteristic, scope="characteristic", max_key_mask_rank=0)

    assert (checked["key_independent"], checked["impossible"], checked["probability"]) == (None, False, None)
    assert checked["verdict"].startswith("key masks of rank 3 > 0")
    assert checked["dependence"]["distribution"] is None

    result = smt.find_key_independent_xor_differential(
        candidates=[(0x09, 0x29, 8)], scope="characteristic", max_key_mask_rank=0
    )
    assert (result["found"], result["candidates_tried"], result["impossible_differentials"]) == (False, 1, [])


def test_a_window_without_trails_decides_nothing(monkeypatch):
    # No trail in the window leaves nothing to split the keys by: the verdict is None, and neither a find nor an
    # impossible differential. The enumeration is replaced, so no solver runs for it.
    _, smt, characteristic = _toyspn1_characteristic(2, 0x09, 0x29, 8)
    monkeypatch.setattr(
        SmtXorQuasidifferentialModel,
        "estimate_fixed_key_probability",
        lambda *args, **kwargs: {"trails": [], "truncated": False},
    )

    checked = smt.check_xor_differential_key_dependence(characteristic, scope="characteristic")

    assert (checked["key_independent"], checked["impossible"], checked["dependence"]) == (None, False, None)
    assert checked["verdict"] == "no quasidifferential trail in the window, nothing decided"

    result = smt.find_key_independent_xor_differential(candidates=[(0x09, 0x29, 8)], scope="characteristic")
    assert (result["found"], result["candidates_tried"], result["impossible_differentials"]) == (False, 1, [])


def test_find_key_independent_xor_differential_skips_ends_no_characteristic_joins():
    # With no key difference a non-zero input difference cannot give a zero output difference, so 0x09 -> 0x00 has
    # no characteristic at any weight, and 0x09 -> 0x29 has none of weight 7, only of weight 8. Neither is checked or
    # counted, both are reported as unjoined, and the search goes on to the next candidate.
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))

    result = smt.find_key_independent_xor_differential(
        candidates=[(0x09, 0x00), (0x09, 0x29, 7), (0x09, 0x29, 8)], scope="characteristic"
    )
    assert result["candidates_tried"] == 1
    checked = result["candidates"][0]
    assert (checked["input_difference"], checked["output_difference"], checked["weight"]) == ("0x09", "0x29", 8)
    assert result["unjoined_candidates"] == [
        {"input_difference": "0x09", "output_difference": "0x00", "weight": None},
        {"input_difference": "0x09", "output_difference": "0x29", "weight": 7},
    ]

    # A list with nothing to check ends the search empty-handed.
    alone = smt.find_key_independent_xor_differential(candidates=[(0x09, 0x00)])
    assert (alone["found"], alone["candidates_tried"], alone["candidates"]) == (False, 0, [])
    assert len(alone["unjoined_candidates"]) == 1


def test_check_xor_differential_key_dependence_refuses_an_unknown_scope():
    smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))

    with pytest.raises(ValueError, match="scope must be"):
        smt.check_xor_differential_key_dependence({}, scope="cluster")


def test_a_bound_on_the_trails_leaves_the_verdict_partial():
    # Stopping the weight after two of the eight trails is reported as truncated: a negative verdict stands, but a
    # positive one would rest on the trails that were left out.
    _, smt, characteristic = _toyspn1_characteristic(2, 0x09, 0x29, 8)

    checked = smt.check_xor_differential_key_dependence(characteristic, scope="characteristic", max_trails_per_weight=2)

    assert (len(checked["trails"]), checked["truncated"], checked["truncated_characteristics"]) == (2, True, False)


# Validation against the quasidifferential trails published by Beyne and Rijmen, CRYPTO 2022 (see published_results).
# Each search fixes every difference of a published characteristic and zero masks at its ends, keeps independent round
# keys, as the paper does, and lists every trail of the weights asked for.


def _trails_by_weight(cipher, fixed_values, weights, fixed_masks=None):
    """Every trail of each weight in ``weights``, with its sign and key masks, for the characteristic fixed."""
    result = SmtXorQuasidifferentialModel(cipher).estimate_fixed_key_probability(
        max(weights),
        min_weight=min(weights),
        fixed_values=fixed_values,
        fixed_masks=fixed_masks,
        key=0,
        solver_name=YICES_EXT,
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
    masks = SmtXorQuasidifferentialModel(speck).boundary_masks() + [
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

    result = SmtXorQuasidifferentialModel(speck).estimate_fixed_key_probability(
        max(published["trails_per_weight"]),
        min_weight=published["characteristic_weight"],
        fixed_values=fixed_state_differences(speck, published["states"]),
        key=_key_integer(speck, {5: k5}),
        solver_name=YICES_EXT,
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

    result = SmtXorQuasidifferentialModel(speck).estimate_fixed_key_probability_distribution(
        published["characteristic_weight"], fixed_values=fixed_values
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

    result = SmtXorQuasidifferentialModel(simon).estimate_fixed_key_probability(
        lightest + 2, min_weight=lightest, fixed_values=fixed_state_differences(simon, states), solver_name=YICES_EXT
    )

    assert not result["truncated"]
    assert result["estimated_probability"] == 2.0 ** -published["average_weight"]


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
    Only the ends of the differential are fixed, so the characteristics are found too. Yices is the fastest of the
    three SMT solvers here (about 20 s, against about 45 s for Z3 and 40 s for MathSAT).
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

    result = SmtXorQuasidifferentialModel(aradi).estimate_fixed_key_probability_distribution(
        12, fixed_values=fixed_values, solver_name=YICES_EXT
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


def test_solve_passes_the_timeout_on(monkeypatch):
    """
    Goal: the solve of the quasidifferential model cuts off the solver like SmtModel.solve does.

    Method: a run cut off is simulated, so that the test does not depend on how long the solver takes.
    """
    timeouts = []

    def cut_off_solver(solver_specs, smt_input, timeout=None):
        timeouts.append(timeout)
        raise SolverCutOff(solver_specs["solver_name"], timeout, timeout)

    monkeypatch.setattr(smt_utils, "run_smt_solver", cut_off_solver)
    smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=1))
    smt.build_xor_quasidifferential_trail_model(weight=0)
    solution = smt.solve(XOR_QUASIDIFFERENTIAL, solver_name=Z3_EXT, allow_unknown=True, timeout_in_seconds=5)

    assert timeouts == [5]
    assert (solution["status"], solution["unknown_reason"]) == (UNKNOWN, "timeout")
    assert solution["qdt_variable_assignment"] == {}
