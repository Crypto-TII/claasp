import pytest
from sage.matrix.constructor import matrix
from sage.rings.finite_rings.finite_field_constructor import FiniteField as GF

from claasp.cipher_modules.models.milp.milp_models.Gurobi.two_subset_division_property import *
from claasp.cipher_modules.models.milp.milp_models.Gurobi.two_subset_division_property import (
    _bits, _rows_and_columns, _zr_cuts)
from claasp.cipher_modules.spn_structure import UnsupportedCipherError
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
from claasp.ciphers.single_component_ciphers.sbox_cipher import SboxCipher
from claasp.ciphers.single_component_ciphers.and_cipher import AndCipher
from claasp.ciphers.single_component_ciphers.or_cipher import OrCipher
from claasp.ciphers.single_component_ciphers.not_cipher import NotCipher
from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
from claasp.ciphers.single_component_ciphers.modadd_cipher import ModaddCipher
from claasp.ciphers.single_component_ciphers.rotate_cipher import RotateCipher
from claasp.ciphers.single_component_ciphers.shift_cipher import ShiftCipher
from claasp.ciphers.single_component_ciphers.linear_layer_cipher import LinearLayerCipher
from claasp.ciphers.single_component_ciphers.permutation_cipher import PermutationCipher
from claasp.ciphers.single_component_ciphers.constant_cipher import ConstantCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.lea_block_cipher import LeaBlockCipher
from claasp.ciphers.block_ciphers.hight_block_cipher import HightBlockCipher
from claasp.ciphers.permutations.keccak_sbox_permutation import KeccakSboxPermutation

"""

Two-subset bit-based division property (2SDP) MILP model.

An INFEASIBLE model proves the chosen output bit balanced over the cube (an integral
distinguisher). Sound but coarser than the exact monomial prediction model, in exchange
for a much cheaper, faster model.

The tests that solve a model require a Gurobi license and are skipped by default; the other
tests do not solve a model.

"""

# uBlock 4-bit S-box.
UBLOCK_SBOX = [0x7, 0x4, 0x9, 0xC, 0xB, 0xA, 0xD, 0x8, 0xF, 0xE, 0x1, 0x6, 0x0, 0x3, 0x2, 0x5]


def test_ublock_sbox_2sdp_table_has_42_trails():
    cipher = SboxCipher(bit_size=4, lookup_table=UBLOCK_SBOX)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    sbox = [c for c in cipher.all_components() if c.type == "sbox"][0]
    table, n, m = milp.get_valid_monomial_exponents_table(sbox)
    assert (n, m) == (4, 4)
    assert sum(len(us) for us in table.values()) == 42


def test_sbox_encoding_flag_defaults_to_onehot():
    # The S-box encoder is one-hot by default and stores whatever flag is passed (no solve).
    cipher = SboxCipher(bit_size=4, lookup_table=UBLOCK_SBOX)
    assert MilpTwoSubsetDivisionPropertyModel(cipher)._sbox_encoding == "onehot"
    assert MilpTwoSubsetDivisionPropertyModel(cipher, sbox_encoding="convexhull")._sbox_encoding == "convexhull"
    assert MilpTwoSubsetDivisionPropertyModel(cipher, sbox_encoding="espresso")._sbox_encoding == "espresso"


def test_unsupported_component_raises():
    # Components without a 2SDP override refuse rather than return an unsound result.
    cipher = UblockBlockCipher(number_of_rounds=1)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    with pytest.raises(NotImplementedError):
        milp.add_fsr_constraints(None)
    with pytest.raises(NotImplementedError):
        milp.add_modmul_constraints(None)
    with pytest.raises(NotImplementedError):
        milp.add_idea_modmul_constraints(None)
    with pytest.raises(NotImplementedError):
        milp.add_variable_rotate_constraints(None)
    with pytest.raises(NotImplementedError):
        milp.add_variable_shift_constraints(None)


@pytest.mark.skip(reason="Requires Gurobi license")
def test_not_is_transparent():
    # NOT x = x + 1 is an XOR with a constant, and the two-subset property is invariant under
    # that, so the trail is the identity: bit i of the output is reachable exactly from bit i
    # of the input, and from nothing else.
    from gurobipy import GRB

    cipher = NotCipher(bit_size=4)
    for target in range(4):
        for source in range(4):
            milp = MilpTwoSubsetDivisionPropertyModel(cipher)
            milp.build_generic_model_for_specific_output_bit(target)
            model = milp._model
            model.Params.OutputFlag = 0
            for i in range(4):
                v = model.getVarByName(f"{cipher.inputs[0]}[{i}]")
                model.addConstr(v == (1 if i == source else 0))
            model.update()
            model.optimize()
            feasible = model.Status == GRB.OPTIMAL
            assert feasible == (source == target), f"NOT: bit {source} -> {target} should be {source == target}"


@pytest.mark.skip(reason="Requires Gurobi license")
def test_is_balanced_at_specific_output_bit_over_cube_ublock_5():
    cipher = UblockBlockCipher(number_of_rounds=5)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    cube = [f"p{i}" for i in list(range(48, 64)) + list(range(112, 128))]
    assert milp.is_balanced_at_specific_output_bit_over_cube(3, cube) is True
    assert milp.is_balanced_at_specific_output_bit_over_cube(0, cube) is False


@pytest.mark.skip(reason="Requires Gurobi license")
def test_is_balanced_over_cube_scan_ublock_5():
    cipher = UblockBlockCipher(number_of_rounds=5)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    cube = [f"p{i}" for i in list(range(48, 64)) + list(range(112, 128))]
    assert milp.is_balanced_over_cube_scan([0, 3], cube) == {0: False, 3: True}


@pytest.mark.skip(reason="Requires Gurobi license")
def test_is_balanced_at_all_output_bits_over_cube_keccak_100_3():
    # Keccak-f[100], 3 rounds: a 7-bit cube (a column + 2 bits) is balanced, below the degree bound 9.
    cipher = KeccakSboxPermutation(number_of_rounds=3, word_size=4)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    assert milp.is_balanced_at_all_output_bits_over_cube([f"p{i}" for i in (0, 4, 8, 12, 16, 20, 24)]) is True
    assert milp.is_balanced_at_all_output_bits_over_cube([f"p{i}" for i in range(7)]) is False


@pytest.mark.skip(reason="Requires Gurobi license")
def test_is_balanced_at_specific_output_bit_over_cube_with_independent_round_keys_ublock_7():
    cipher = UblockBlockCipher(number_of_rounds=7)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    cube = [f"p{i}" for i in range(128) if i not in {0, 1, 2, 3}]
    assert milp.is_balanced_at_specific_output_bit_over_cube_with_independent_round_keys(0, cube) is True


@pytest.mark.skip(reason="Requires Gurobi license")
def test_is_cube_monomial_feasible_at_specific_output_bit_over_cube_keyless_ublock_6():
    cipher = UblockBlockCipher(number_of_rounds=6)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    cube = [f"p{i}" for i in range(36, 64)] + [f"p{i}" for i in range(100, 128)]
    assert milp.is_cube_monomial_feasible_at_specific_output_bit_over_cube_keyless(1, cube) is True


@pytest.mark.skip(reason="Requires Gurobi license")
def test_and_and_or_two_subset_trails():
    # y = x0 & x1 and y = x0 | x1 have the same two-subset trails: with the output exponent fixed
    # to 1 the feasible inputs are exactly (0,1), (1,0), (1,1)
    from gurobipy import GRB

    for cipher in (AndCipher(word_bit_size=1, number_of_inputs=2), OrCipher(word_bit_size=1, number_of_inputs=2)):
        feasible = []
        for a0 in (0, 1):
            for a1 in (0, 1):
                milp = MilpTwoSubsetDivisionPropertyModel(cipher)
                milp.build_generic_model_for_specific_output_bit(0)
                model = milp._model
                model.Params.OutputFlag = 0
                model.addConstr(model.getVarByName(f"{cipher.inputs[0]}[0]") == a0)
                model.addConstr(model.getVarByName(f"{cipher.inputs[1]}[0]") == a1)
                model.update()
                model.optimize()
                if model.Status == GRB.OPTIMAL:
                    feasible.append((a0, a1))
        assert feasible == [(0, 1), (1, 0), (1, 1)]


@pytest.mark.skip(reason="Requires Gurobi license")
def test_is_balanced_over_cube_scan_simon32_13():
    # Xiang et al. 2016, E.1: 13-round SIMON32, (c a^15, a^16) -> (?^16, b^16); nothing one round later.
    cube = [f"p{i}" for i in range(1, 32)]
    cipher = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=13)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    result = milp.is_balanced_over_cube_scan(list(range(32)), cube, independent_round_keys=True)
    assert [j for j in range(32) if result[j]] == list(range(16, 32))
    cipher = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=14)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    assert milp.is_balanced_at_specific_output_bit_over_cube_with_independent_round_keys(16, cube) is False


def test_keyless_model_refused_when_round_keys_are_added():
    # HIGHT adds its subkeys modularly: dropping them is not sound, the independent-key model must be used
    milp = MilpTwoSubsetDivisionPropertyModel(HightBlockCipher(number_of_rounds=2))
    with pytest.raises(ValueError):
        milp._keyless_submodel(keep_round_key_injection=False)


@pytest.mark.skip(reason="Requires Gurobi license")
def test_is_cube_monomial_feasible_keyless_lea_6():
    # Sun et al. (ePrint 2016/1101) B.2: 6-round LEA, (A^32, C^32, C^32, C^32) -> bit 4 of word X1 balanced, only
    cipher = LeaBlockCipher(block_bit_size=128, key_bit_size=128, number_of_rounds=6, reorder_input_and_output=False)
    milp = MilpTwoSubsetDivisionPropertyModel(cipher)
    cube = [f"p{i}" for i in range(32)]
    assert milp.is_cube_monomial_feasible_at_specific_output_bit_over_cube_keyless(36, cube) is False
    assert milp.is_cube_monomial_feasible_at_specific_output_bit_over_cube_keyless(37, cube) is True


def _admitted_trails(cipher, **kwargs):
    # {(u, q)}: the model admits input exponent u reaching output bit q. Bit j of u is the
    # j-th bit of the concatenated cipher inputs, MSB first inside each input.
    from gurobipy import GRB

    bits = [(name, i) for name, size in zip(cipher.inputs, cipher.inputs_bit_size) for i in range(size)]
    admitted = set()
    for q in range(cipher.output_bit_size):
        for u in range(1 << len(bits)):
            milp = MilpTwoSubsetDivisionPropertyModel(cipher, **kwargs)
            milp.build_generic_model_for_specific_output_bit(q)
            model = milp._model
            model.Params.OutputFlag = 0
            for j, (name, i) in enumerate(bits):
                var = model.getVarByName(f"{name}[{i}]")
                if var is not None:
                    model.addConstr(var == ((u >> j) & 1))
            model.update()
            model.optimize()
            if model.Status == GRB.OPTIMAL:
                admitted.add((u, q))
    return admitted


@pytest.mark.skip(reason="Requires Gurobi license")
def test_xor_two_subset_trails():
    # Xiang et al. Prop. 3: b = a_0 + a_1, so the two inputs are never active together
    cipher = XorCipher(word_bit_size=1, number_of_inputs=2)
    assert _admitted_trails(cipher) == {(0b01, 0), (0b10, 0)}


@pytest.mark.skip(reason="Requires Gurobi license")
def test_modadd_two_subset_trails():
    # z = a + b mod 4. Bits 0,1 of u are a's MSB,LSB and bits 2,3 are b's; output bit 1 is the LSB.
    cipher = ModaddCipher(word_bit_size=2, number_of_inputs=2)
    # the low output bit is a plain XOR, so it refuses both low inputs at once (0b1010);
    # the high bit does reach them, through the carry monomial a_lsb * b_lsb
    assert _admitted_trails(cipher) == {
        (0b0001, 0), (0b0010, 0), (0b0100, 0), (0b1000, 0), (0b1010, 0),
        (0b0010, 1), (0b1000, 1),
    }


@pytest.mark.skip(reason="Requires Gurobi license")
def test_rotate_is_a_relabelling():
    # ROTATE moves weight without creating or destroying it: one trail per output bit
    cipher = RotateCipher(bit_size=4, rotation_amount=1)
    assert _admitted_trails(cipher) == {(1 << ((q + 3) % 4), q) for q in range(4)}


@pytest.mark.skip(reason="Requires Gurobi license")
def test_shift_drops_the_shifted_in_bit():
    # SHIFT loses a bit: nothing reaches output bit 0, which is therefore balanced for free
    cipher = ShiftCipher(bit_size=4, shift_amount=1)
    assert _admitted_trails(cipher) == {(1 << (q - 1), q) for q in (1, 2, 3)}


@pytest.mark.skip(reason="Requires Gurobi license")
def test_linear_layer_copy_is_weight_preserving():
    # output j is column j of the matrix, so every input bit feeds two outputs and the COPY
    # rule applies; sum(copies) == original then caps each output bit at weight one
    cipher = LinearLayerCipher(bit_size=3, description=[[1, 1, 0], [0, 1, 1], [1, 0, 1]])
    assert _admitted_trails(cipher) == {
        (0b001, 0), (0b100, 0), (0b001, 1), (0b010, 1), (0b010, 2), (0b100, 2)
    }


@pytest.mark.skip(reason="Requires Gurobi license")
def test_permutation_is_a_relabelling():
    # the default description reverses the bits
    cipher = PermutationCipher(bit_size=4)
    assert _admitted_trails(cipher) == {(1 << (3 - q), q) for q in range(4)}


@pytest.mark.skip(reason="Requires Gurobi license")
def test_constant_carries_no_weight():
    # constant bits are fixed to 0, so no trail reaches any output bit
    assert _admitted_trails(ConstantCipher(output_bit_size=3, value=2)) == set()


def _cut_value(cut, a, b):
    # left-hand side of the cut (see _zr_cuts) at the step a -> b
    a_plus, a_minus, b_plus, b_minus, _ = cut
    return (sum(a >> k & 1 for k in a_plus) - sum(a >> k & 1 for k in a_minus)
            + sum(b >> k & 1 for k in b_plus) - sum(b >> k & 1 for k in b_minus))


def test_zr_cuts_agree_with_the_determinant():
    # all 1024 steps a -> b on 5 bits, for an invertible and a singular matrix: no cut exactly for the ZR steps
    # (same weight and L[b, a] invertible), and each cut is violated by its step and satisfied by every ZR step
    invertible = [[1, 1, 0, 1, 0], [0, 1, 1, 0, 1], [1, 0, 1, 1, 0], [0, 1, 0, 1, 1], [1, 0, 1, 0, 1]]
    singular = [[1, 1, 0, 0, 0], [1, 1, 0, 0, 0], [0, 0, 1, 1, 0], [0, 1, 0, 1, 1], [1, 0, 1, 0, 1]]
    for entries in (invertible, singular):
        L = matrix(GF(2), entries)
        layer = (*_rows_and_columns(L), _rows_and_columns(L.inverse()) if L.is_invertible() else None)
        steps = [(a, b) for a in range(32) for b in range(32)]
        valid = [(a, b) for a, b in steps if len(_bits(a)) == len(_bits(b))
                 and L.matrix_from_rows_and_columns(_bits(b), _bits(a)).is_invertible()]
        for a, b in steps:
            cuts = _zr_cuts(a, b, layer)
            assert (cuts == []) == ((a, b) in valid)
            for cut in cuts:
                assert _cut_value(cut, a, b) < cut[-1]
                assert all(_cut_value(cut, *step) >= cut[-1] for step in valid)


def test_exact_linear_layers_need_an_spn():
    # SIMON is not an SPN, so SpnStructure refuses it
    with pytest.raises(UnsupportedCipherError):
        MilpTwoSubsetDivisionPropertyModel(SimonBlockCipher(number_of_rounds=2), exact_linear_layers=True)


def _step_is_feasible(cipher, input_bits, output_bits, exact_linear_layers):
    # True if the model has a trail from the plaintext exponent with 1 exactly on input_bits to the output exponent
    # with 1 exactly on output_bits
    from gurobipy import GRB

    milp = MilpTwoSubsetDivisionPropertyModel(cipher, exact_linear_layers=exact_linear_layers)
    milp.build_model_with_input_output_constraints(output_bits)
    model = milp._model
    for i in range(cipher.inputs_bit_size[0]):
        var = model.getVarByName(f"plaintext[{i}]")
        if var is not None:
            model.addConstr(var == (1 if i in input_bits else 0))
    milp._optimize()
    return model.Status == GRB.OPTIMAL


@pytest.mark.skip(reason="Requires Gurobi license")
def test_exact_linear_layers_reject_a_singular_step_ublock_1():
    # one keyless round (S-box layer, then L): nibbles 0 and 1 enter as 1111 and stay 1111 through the S-boxes.
    # To output nibbles 0 and 2, L[b, a] = [[I_4, I_4], [I_4, I_4]] is singular: COPY and XOR admit the step, the
    # exact rule does not. To output nibbles 0 and 1, L[b, a] is invertible and the exact rule admits it.
    cipher = UblockBlockCipher(number_of_rounds=1).remove_key_schedule(keep_round_key_injection=False)
    nibbles_0_1, nibbles_0_2 = list(range(8)), list(range(4)) + list(range(8, 12))
    assert _step_is_feasible(cipher, nibbles_0_1, nibbles_0_2, exact_linear_layers=False)
    assert not _step_is_feasible(cipher, nibbles_0_1, nibbles_0_2, exact_linear_layers=True)
    assert _step_is_feasible(cipher, nibbles_0_1, nibbles_0_1, exact_linear_layers=True)
