import pytest

from claasp.components import BitVectorSBox, ModularAdd
from claasp.primitives import Present, Speck
from claasp.representations.constraints.cp import (
    PresentXorDifferentialCPModel,
    WordXorDifferentialCPModel,
)
from claasp.representations.constraints.milp import (
    PresentXorDifferentialMILPModel,
    WordXorDifferentialMILPModel,
)
from claasp.representations.constraints.sat import WordXorDifferentialSATModel
from claasp.representations.constraints.smt import (
    WordXorDifferentialSMTModel,
    WordXorLinearSMTModel,
)
from claasp.semantics import XOR_DIFFERENTIAL, XOR_LINEAR
from claasp.semantics.cryptanalysis import (
    ComponentSemanticsBinding,
    PropagationProblem,
)


def test_milp_and_cp_composition_consume_the_same_component_override():
    primitive = Present(number_of_rounds=2)
    component = next(item for item in primitive.graph.components if isinstance(item, BitVectorSBox))
    base = PropagationProblem(primitive, XOR_DIFFERENTIAL).registry
    calls = {"milp": 0, "cp": 0}

    class CountingProvider:
        def __init__(self, provider, counter):
            self.provider = provider
            self.counter = counter

        def transition(self, input_patterns, output_pattern):
            calls[self.counter] += 1
            return self.provider.transition(input_patterns, output_pattern)

    def problem_for(counter, maximum_weight=None):
        registry = base.register(
            ComponentSemanticsBinding(
                XOR_DIFFERENTIAL,
                BitVectorSBox,
                lambda selected: CountingProvider(
                    base.provider(selected, XOR_DIFFERENTIAL), counter
                ),
                component_id=component.component_id,
            )
        )
        return PropagationProblem(
            primitive,
            XOR_DIFFERENTIAL,
            registry=registry,
            maximum_weight=maximum_weight,
        )

    PresentXorDifferentialMILPModel(problem_for("milp")).milp_model()
    PresentXorDifferentialCPModel(problem_for("cp", 4)).cp_model()

    assert calls == {"milp": 256, "cp": 256}


def _counting_registry(component, semantics, calls, key):
    base = PropagationProblem(Present(number_of_rounds=2), semantics).registry

    class CountingProvider:
        def __init__(self, provider):
            self.provider = provider

        def transition(self, input_patterns, output_pattern):
            calls[key] = calls.get(key, 0) + 1
            return self.provider.transition(input_patterns, output_pattern)

    return base.register(
        ComponentSemanticsBinding(
            semantics,
            BitVectorSBox,
            lambda selected: CountingProvider(base.provider(selected, semantics)),
            component_id=component.component_id,
        )
    )


def test_generic_models_of_every_backend_consume_a_component_override():
    primitive = Present(number_of_rounds=2)
    component = next(item for item in primitive.graph.components if isinstance(item, BitVectorSBox))
    calls: dict[str, int] = {}
    options = {"nonzero_input": "plaintext", "fixed_input_differences": {"key": 0}}

    def registry(key, semantics=XOR_DIFFERENTIAL):
        return _counting_registry(component, semantics, calls, key)

    WordXorDifferentialSMTModel(
        primitive, maximum_weight=4, registry=registry("smt"), **options
    ).smt_formula()
    WordXorDifferentialSATModel(
        primitive, maximum_weight=4, registry=registry("sat"), **options
    ).cnf_formula()
    WordXorDifferentialMILPModel(primitive, registry=registry("milp"), **options).milp_model()
    WordXorDifferentialCPModel(
        primitive, maximum_weight=4, registry=registry("cp"), **options
    ).cp_model()
    WordXorLinearSMTModel(
        primitive,
        maximum_weight=4,
        registry=registry("linear", XOR_LINEAR),
        nonzero_input="plaintext",
        fixed_inputs={"key": 0},
    ).smt_formula()

    # One full enumeration of the 4-bit S-box's 256 input/output pairs each.
    assert calls == {"smt": 256, "sat": 256, "milp": 256, "cp": 256, "linear": 256}


def test_generic_models_refuse_overrides_of_natively_encoded_components():
    class Replacement:
        def transition(self, input_patterns, output_pattern):
            raise AssertionError("never asked")

    registry = PropagationProblem(Speck(number_of_rounds=1), XOR_DIFFERENTIAL).registry.register(
        ComponentSemanticsBinding(XOR_DIFFERENTIAL, ModularAdd, lambda selected: Replacement())
    )
    with pytest.raises(NotImplementedError, match="only S-box semantics"):
        WordXorDifferentialSMTModel(Speck(number_of_rounds=1), registry=registry)
