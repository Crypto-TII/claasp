"""Whole-graph monomial-trail composition tests."""

from typing import cast

import pytest

from claasp import primitives
from claasp.analysis import MonomialTrail, MonomialTrailSemantics, MonomialTrailStep
from claasp.primitives import Present, Speck


@pytest.mark.parametrize(
    ("rounds", "output_mask", "input_mask"),
    # Canonical predecessors recorded from the former PRESENT-only composer.
    ((1, 0xF0F0, 0x1111000011110000), (2, 0xF0F0, 0x3000300030003), (3, 0xF0F0, 0xAA)),
)
def test_present_predecessors_match_the_former_present_composer(rounds, output_mask, input_mask):
    semantics = MonomialTrailSemantics(Present(number_of_rounds=rounds))

    trail = semantics.predecessor_trail(output_mask)

    assert trail.input_mask == input_mask
    assert trail.output_mask == output_mask
    assert semantics.check(trail)


@pytest.mark.parametrize(
    ("family", "rounds"), (("ToySPN1", 2), ("Rectangle", 1), ("Skinny", 1), ("Simon", 2))
)
def test_predecessors_of_other_graphs_pass_the_independent_checker(family, rounds):
    semantics = MonomialTrailSemantics(getattr(primitives, family)(number_of_rounds=rounds))

    trail = semantics.predecessor_trail(1)

    assert len(trail.steps) == len(semantics.components)
    assert semantics.check(trail)


def _replace(trail, index, step):
    steps = trail.steps[:index] + (step,) + trail.steps[index + 1 :]
    return MonomialTrail(
        trail.input_mask, trail.output_mask, trail.width, steps, trail.variable_group, "edited"
    )


def test_checker_rejects_broken_transitions_and_fanout():
    semantics = MonomialTrailSemantics(Present(number_of_rounds=1))
    trail = semantics.predecessor_trail(1)
    index = next(i for i, step in enumerate(trail.steps) if step.output_mask)
    step = trail.steps[index]

    impossible = MonomialTrailStep(step.component_id, step.input_mask, step.output_mask ^ 1)
    renamed = MonomialTrailStep("other", step.input_mask, step.output_mask)
    shifted = MonomialTrail(
        trail.input_mask ^ 1,
        trail.output_mask,
        trail.width,
        trail.steps,
        trail.variable_group,
        trail.provenance,
    )

    assert not semantics.check(_replace(trail, index, impossible))
    assert not semantics.check(_replace(trail, index, renamed))
    assert not semantics.check(shifted)
    assert not semantics.check(cast(MonomialTrail, trail.steps))


def test_unsupported_components_and_inputs_are_rejected():
    with pytest.raises(NotImplementedError, match="ModularAdd"):
        MonomialTrailSemantics(Speck(number_of_rounds=1))
    with pytest.raises(ValueError, match="unknown variable input"):
        MonomialTrailSemantics(Present(number_of_rounds=1), "tweak")
    semantics = MonomialTrailSemantics(Present(number_of_rounds=1))
    with pytest.raises(ValueError, match="output_mask"):
        semantics.predecessor_trail(1 << 64)
