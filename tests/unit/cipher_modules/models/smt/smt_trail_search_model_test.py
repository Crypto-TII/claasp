import pytest

from claasp.cipher_modules.models.smt.smt_model import SmtModel
from claasp.cipher_modules.models.smt.smt_models.smt_cipher_model import SmtCipherModel
from claasp.cipher_modules.models.smt.smt_models.smt_deterministic_truncated_xor_differential_model import (
    SmtDeterministicTruncatedXorDifferentialModel,
)
from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
from claasp.cipher_modules.models.smt.smt_trail_search_model import SmtTrailSearchModel

TRAIL_SEARCH_METHODS = (
    "_search_trail_down_to_weight",
    "_search_trail_up_from_weight",
    "_solver_status_from_above",
)


# Goal: only the models searching trails of lowest weight get the trail searches.
@pytest.mark.parametrize("model_class", [SmtXorDifferentialModel, SmtXorLinearModel])
def test_trail_search_models_inherit_the_searches(model_class):
    assert issubclass(model_class, SmtTrailSearchModel)
    assert all(hasattr(model_class, method) for method in TRAIL_SEARCH_METHODS)


@pytest.mark.parametrize(
    "model_class",
    [SmtCipherModel, SmtDeterministicTruncatedXorDifferentialModel, SmtXorQuasidifferentialModel],
)
def test_other_models_do_not_inherit_the_searches(model_class):
    assert issubclass(model_class, SmtModel)
    assert not issubclass(model_class, SmtTrailSearchModel)
    assert not any(hasattr(model_class, method) for method in TRAIL_SEARCH_METHODS)


def test_smt_model_has_no_trail_search():
    assert not any(hasattr(SmtModel, method) for method in TRAIL_SEARCH_METHODS)
