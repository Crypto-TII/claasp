"""Recognise the two-word ARX round shape of a graph from its wiring.

A graph has this shape when its state is two equally wide words ``(L, R)``
and every round computes

.. math::

    L' = (L \\ggg \\alpha) \\boxplus R \\oplus k, \\qquad R' = (R \\lll \\beta) \\oplus L'

for per-round rotation amounts and an optional key injection. The Speck
family is built this way, but nothing here reads a primitive name: the
rotations, the addition and the key injections are all found by following
the bits each component consumes and produces.
"""

from dataclasses import dataclass

from claasp.components import ModularAdd, Rotate, Xor
from claasp.graph import Primitive
from claasp.unit_types import Word

SHAPE_MESSAGE = (
    "the ARX search needs a graph whose rounds all read a two-word state as "
    "(L >>> alpha) + R, (R <<< beta) xor L'"
)


@dataclass(frozen=True, slots=True)
class _ArxRound:
    """One two-word ARX round, named by its state addition and rotations."""

    addition_id: str
    alpha: int
    beta: int


@dataclass(frozen=True, slots=True)
class ArxShape:
    """The two-word ARX wiring a graph was found to have."""

    state_input: str
    width: int
    rounds: tuple[_ArxRound, ...]


def _bit_sources(graph, component):
    return tuple(tuple(graph.selection_bit_sources(selection)) for selection in component.inputs)


def _produced_bits(component, width):
    return tuple((component.component_id, bit) for bit in range(width))


def _unique(candidates):
    found = [item for index, item in zip(range(2), candidates)]
    return found[0] if len(found) == 1 else None


def _arx_round_shape(graph, round_components, left, right, width):
    """Return one round's shape and its output words, or ``None``."""

    alpha = _unique(
        item
        for item in round_components
        if isinstance(item, Rotate) and _bit_sources(graph, item) == (left,)
    )
    beta = _unique(
        item
        for item in round_components
        if isinstance(item, Rotate) and _bit_sources(graph, item) == (right,)
    )
    if alpha is None or beta is None:
        return None
    addition = _unique(
        item
        for item in round_components
        if isinstance(item, ModularAdd)
        and _bit_sources(graph, item) == (_produced_bits(alpha, width), right)
    )
    if addition is None:
        return None
    # Follow any round-key injection; a key difference of zero leaves the
    # addition output and the next left word with the same difference.
    produced = _produced_bits(addition, width)
    while True:
        injection = _unique(
            item
            for item in round_components
            if isinstance(item, Xor)
            and produced in _bit_sources(graph, item)
            and _produced_bits(beta, width) not in _bit_sources(graph, item)
        )
        if injection is None:
            break
        produced = _produced_bits(injection, width)
    combined = _unique(
        item
        for item in round_components
        if isinstance(item, Xor)
        and set(_bit_sources(graph, item)) == {_produced_bits(beta, width), produced}
    )
    if combined is None:
        return None
    shape = _ArxRound(
        addition.component_id,
        alpha.amount if alpha.direction == "right" else (width - alpha.amount) % width,
        beta.amount if beta.direction == "left" else (width - beta.amount) % width,
    )
    return shape, produced, _produced_bits(combined, width)


def arx_shape(primitive: Primitive) -> ArxShape:
    """Recognise the two-word ARX wiring of a graph, by structure alone."""

    graph = primitive.graph
    names = [name for name in graph.input_arrays if name != "key"]
    state = graph.input_arrays[names[0]] if len(names) == 1 else None
    if (
        state is None
        or not isinstance(state.array_type.unit_type, Word)
        or state.array_type.unit_count != 2
        or not graph.rounds
    ):
        raise NotImplementedError(SHAPE_MESSAGE)
    width = state.array_type.unit_type.width
    left = tuple((names[0], bit) for bit in range(width))
    right = tuple((names[0], bit) for bit in range(width, 2 * width))
    rounds = []
    for round_ in graph.rounds:
        found = _arx_round_shape(graph, round_.components, left, right, width)
        if found is None:
            raise NotImplementedError(SHAPE_MESSAGE)
        shape, left, right = found
        rounds.append(shape)
    output = graph.output
    if output is None or tuple(graph.selection_bit_sources(output)) != left + right:
        raise NotImplementedError(SHAPE_MESSAGE)
    return ArxShape(names[0], width, tuple(rounds))
