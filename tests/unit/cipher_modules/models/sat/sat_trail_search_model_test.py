import pytest

from claasp.cipher import Cipher
from claasp.cipher_modules.models.sat.cms_models.cms_cipher_model import CmsSatCipherModel
from claasp.cipher_modules.models.sat.cms_models.cms_xor_differential_model import CmsSatXorDifferentialModel
from claasp.cipher_modules.models.sat.cms_models.cms_xor_linear_model import CmsSatXorLinearModel
from claasp.cipher_modules.models.sat.sat_model import SatModel
from claasp.cipher_modules.models.sat.sat_models.sat_bitwise_deterministic_truncated_xor_differential_model import (
    SatBitwiseDeterministicTruncatedXorDifferentialModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_bitwise_impossible_xor_differential_model import (
    SatBitwiseImpossibleXorDifferentialModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_cipher_model import SatCipherModel
from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
from claasp.cipher_modules.models.sat.sat_models.sat_probabilistic_xor_truncated_differential_model import (
    SatProbabilisticXorTruncatedDifferentialModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_windowed_probabilistic_truncated_xor_differential_model import (
    SatWindowedProbabilisticTruncatedXorDifferentialModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_shared_difference_paired_input_differential_linear_model import (
    SharedDifferencePairedInputDifferentialLinearModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_shared_difference_paired_input_differential_model import (
    SharedDifferencePairedInputDifferentialModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_truncated_xor_differential_model import (
    SatTruncatedXorDifferentialModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
from claasp.cipher_modules.models.sat.sat_trail_search_model import SatTrailSearchModel
from claasp.cipher_modules.models.sat.solvers import CRYPTOMINISAT_EXT
from claasp.cipher_modules.models.utils import set_fixed_variables
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.name_mappings import INPUT_PLAINTEXT, SATISFIABLE

TRAIL_SEARCH_METHODS = (
    "_component_propagation_variables",
    "_find_lowest_weight_trail_with_matsui_bounds",
    "_hw_variables_by_round",
    "_search_trail_down_to_weight",
    "_search_trail_up_from_weight",
)


# Goal: only the models searching trails of lowest weight get the trail searches.
@pytest.mark.parametrize(
    "model_class",
    [
        SatXorDifferentialModel,
        SatXorLinearModel,
        SatDifferentialLinearModel,
        CmsSatXorDifferentialModel,
        CmsSatXorLinearModel,
        # it inherits the searches through SatXorDifferentialModel
        SatProbabilisticXorTruncatedDifferentialModel,
    ],
)
def test_trail_search_models_inherit_the_searches(model_class):
    assert issubclass(model_class, SatTrailSearchModel)
    assert all(hasattr(model_class, method) for method in TRAIL_SEARCH_METHODS)


@pytest.mark.parametrize(
    "model_class",
    [
        SatCipherModel,
        CmsSatCipherModel,
        SatTruncatedXorDifferentialModel,
        SatBitwiseDeterministicTruncatedXorDifferentialModel,
        SatBitwiseImpossibleXorDifferentialModel,
        SatWindowedProbabilisticTruncatedXorDifferentialModel,
        SharedDifferencePairedInputDifferentialModel,
        SharedDifferencePairedInputDifferentialLinearModel,
    ],
)
def test_other_models_do_not_inherit_the_searches(model_class):
    assert issubclass(model_class, SatModel)
    assert not issubclass(model_class, SatTrailSearchModel)
    assert not any(hasattr(model_class, method) for method in TRAIL_SEARCH_METHODS)


def test_sat_model_has_no_trail_search():
    assert not any(hasattr(SatModel, method) for method in TRAIL_SEARCH_METHODS)


# Goal: the propagation variables of the components, needed only by the search with Matsui bounds, must be given by
# each model having that search; the models without it (as the differential-linear one) do not define them.
def test_component_propagation_variables_are_not_defined_by_default():
    speck = SpeckBlockCipher(number_of_rounds=2)
    model = SatTrailSearchModel(speck)
    component = speck.all_components()[0]
    with pytest.raises(NotImplementedError, match="propagation variables"):
        model._component_propagation_variables(component)
    assert (
        SatDifferentialLinearModel._component_propagation_variables
        is SatTrailSearchModel._component_propagation_variables
    )
    for model_class in (SatXorDifferentialModel, SatXorLinearModel):
        assert model_class._component_propagation_variables is not SatTrailSearchModel._component_propagation_variables


# Goal: the searches from above refuse the parallel counter, which fixes the weight of each step exactly instead of
# bounding it (see test_search_from_above_needs_a_weight_bound).
@pytest.mark.parametrize(
    "model_class, search",
    [
        (SatXorDifferentialModel, lambda model: model.find_lowest_weight_xor_differential_trail(
            solver_name=CRYPTOMINISAT_EXT, search_from="above")),
        (SatXorDifferentialModel, lambda model: model.find_xor_differential_trail_down_to_weight(
            0, solver_name=CRYPTOMINISAT_EXT)),
        (SatXorDifferentialModel, lambda model: model.search_xor_differential_trail_down_to_weight(
            0, 60, solver_name=CRYPTOMINISAT_EXT)),
        (SatXorLinearModel, lambda model: model.find_lowest_weight_xor_linear_trail(
            solver_name=CRYPTOMINISAT_EXT, search_from="above")),
        (SatXorLinearModel, lambda model: model.find_xor_linear_trail_down_to_weight(
            0, solver_name=CRYPTOMINISAT_EXT)),
        (SatXorLinearModel, lambda model: model.search_xor_linear_trail_down_to_weight(
            0, 60, solver_name=CRYPTOMINISAT_EXT)),
    ],
    ids=[
        "differential lowest weight from above",
        "differential down to weight",
        "differential down to weight with cut-off",
        "linear lowest weight from above",
        "linear down to weight",
        "linear down to weight with cut-off",
    ],
)
def test_search_from_above_with_the_parallel_counter(model_class, search):
    model = model_class(SpeckBlockCipher(number_of_rounds=2), counter="parallel")
    with pytest.raises(ValueError, match="No search from above allowed using parallel counter"):
        search(model)


def test_search_from_above_needs_a_weight_bound():
    """
    Goal: each step of the search from above needs a bound on the weight, which the parallel counter does not give.

    Method: the S-box x^3 over GF(2^3) is APN, so each trail through it weighs exactly 2. A search from above starting
    at weight 3 finds a trail of weight 2; with the parallel counter, its first step would look for a trail of weight
    exactly 3, find none, and wrongly answer that no trail of weight at most 3 exists.
    """
    table = [0, 1, 3, 4, 5, 6, 7, 2]
    differences = {table[x] ^ table[x ^ a] for a in range(1, 8) for x in range(8)}
    ddt_entries = {
        sum(table[x] ^ table[x ^ a] == b for x in range(8)) for a in range(1, 8) for b in differences
    } - {0}
    assert ddt_entries == {2}
    cipher = Cipher("apn_sbox", "permutation", [INPUT_PLAINTEXT], [3], 3)
    cipher.add_round()
    sbox = cipher.add_sbox_component([INPUT_PLAINTEXT], [list(range(3))], 3, table)
    cipher.add_cipher_output_component([sbox.id], [list(range(3))], 3)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(3), bit_values=[0] * 3
    )

    sat = SatXorDifferentialModel(cipher)
    trail = sat.find_xor_differential_trail_down_to_weight(
        0, [plaintext], solver_name=CRYPTOMINISAT_EXT, start_weight=3
    )
    assert (trail["status"], trail["total_weight"]) == (SATISFIABLE, 2.0)

    sat = SatXorDifferentialModel(cipher, counter="parallel")
    with pytest.raises(ValueError, match="No search from above allowed using parallel counter"):
        sat.find_xor_differential_trail_down_to_weight(0, [plaintext], solver_name=CRYPTOMINISAT_EXT, start_weight=3)
