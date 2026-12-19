import pytest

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
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher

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
