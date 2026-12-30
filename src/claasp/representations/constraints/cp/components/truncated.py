"""Deterministic-truncated CP component encodings."""

from dataclasses import dataclass
from itertools import product

from claasp.representations.constraints import (
    ConstraintBackend,
    ConstraintModelApplication,
    _direct_model,
    _verified_model,
)
from claasp.representations.constraints.cp.lowering import BooleanMiniZincLowerer
from claasp.representations.constraints.cp.model import MiniZincModel
from claasp.semantics.cryptanalysis import (
    SBoxTransitionSemantics,
    TruncatedBit,
    TruncatedXorDifference,
)


class ModularAddDeterministicTruncatedCPModel:
    """Expose the recovered paired-carry modular-add relation in MiniZinc.

    EXAMPLES::

        >>> model = ModularAddDeterministicTruncatedCPModel(4)
        >>> query = model.cp_model(
        ...     left_pattern="0001", right_pattern="0001", output_pattern="???0"
        ... )
        >>> (len(query.declarations), len(query.constraints))
        (32, 71)
    """

    model_provenance = _direct_model(
        ConstraintBackend.CP,
        "ModularAddDeterministicTruncatedCPModel",
        "deterministic_truncated_xor",
        "MiniZinc translation of legacy two-bit paired-carry clauses",
        "The recovered Boolean clauses are translated exactly to MiniZinc.",
    )

    def __init__(self, width: int) -> None:
        from claasp.representations.constraints.sat.components.modular_add import (
            ModularAddDeterministicTruncatedSATModel,
        )

        self._sat_model = ModularAddDeterministicTruncatedSATModel(width)
        self.width = self._sat_model.width
        self._query: MiniZincModel | None = None

    def cp_model(self, *, left_pattern=None, right_pattern=None, output_pattern=None):
        """Return paired-carry constraints with optional fixed ternary patterns."""

        from claasp.representations.constraints.sat.model import CNFFormula

        formula = self._sat_model.cnf_formula()
        indices = {name: index for index, name in enumerate(formula.variables, 1)}
        clauses = list(formula.clauses)
        provenance = list(formula.provenance)
        for prefix, pattern in (
            ("left", left_pattern),
            ("right", right_pattern),
            ("output", output_pattern),
        ):
            if pattern is None:
                continue
            encoded = self._sat_model.encode_pattern(pattern)
            if len(encoded) != self.width:
                raise ValueError(f"patterns must contain {self.width} bits")
            for bit, pair in enumerate(encoded):
                for field, value in zip(("unknown", "value"), pair):
                    index = indices[f"{prefix}_{bit}_{field}"]
                    clauses.append(((index if value else -index),))
                    provenance.append(f"fixed_{prefix}")
        lowered = BooleanMiniZincLowerer().lower(
            CNFFormula(formula.variables, tuple(clauses), tuple(provenance))
        )
        self._query = MiniZincModel(
            lowered.declarations,
            lowered.constraints,
            lowered.solve,
            lowered.includes,
            lowered.outputs,
            lowered.provenance,
            lowered.name_mapping,
            (ConstraintModelApplication(self.model_provenance),),
        )
        return self._query

    def decode_transition(self, assignment):
        """Decode and independently validate one CP assignment."""

        if self._query is None:
            raise ValueError("build the CP model before decoding")
        return self._sat_model.decode_transition(assignment)


@dataclass(frozen=True, slots=True)
class HybridImpossibleBoundaryResult:
    """Decoded bitwise or tagged-word contradiction at one middle boundary.

    EXAMPLES::

        >>> result = HybridImpossibleBoundaryResult((10, 10), (0, 0), (), (0,))
        >>> result.tagged_groups
        (0,)
    """

    forward: tuple[int, ...]
    backward: tuple[int, ...]
    bitwise_positions: tuple[int, ...]
    tagged_groups: tuple[int, ...]


class HybridImpossibleBoundaryCPModel:
    """Recover the legacy hybrid bitwise/tagged-word incompatibility rule.

    Values 0, 1, and 2 mean known zero, known one, and unknown. Positive
    multiples of ten identify all bits activated by the same nonlinear
    component. A boundary contradicts either at a known bit or when one side
    has one uniform nonlinear tag across a reviewed group and the other is
    zero across that group.

    EXAMPLES::

        >>> model = HybridImpossibleBoundaryCPModel(4, ((0, 1, 2, 3),))
        >>> query = model.cp_model(forward=(10, 10, 10, 10), backward=(0, 0, 0, 0))
        >>> (len(query.declarations), query.constraints[-1])
        (4, 'constraint exists(i in 0..4)(contradiction[i]);')
    """

    model_provenance = _verified_model(
        ConstraintBackend.CP,
        "HybridImpossibleBoundaryCPModel",
        "hybrid_impossible_xor_differential",
        "legacy bitwise-or-tagged-nonlinear middle incompatibility",
        "10.1007/978-3-032-10536-3_6",
        "Impossible Differentials Automation: Model Generation and New Techniques",
        "section 4.2, Objective function, items 1 and 2",
    )

    def __init__(self, width: int, nonlinear_groups, *, maximum_tag: int = 800) -> None:
        groups = tuple(tuple(group) for group in nonlinear_groups)
        if not isinstance(width, int) or isinstance(width, bool) or width < 1:
            raise ValueError("width must be a positive integer")
        if maximum_tag < 10 or maximum_tag % 10:
            raise ValueError("maximum_tag must be a positive multiple of ten")
        if any(
            not group
            or len(set(group)) != len(group)
            or any(not isinstance(position, int) or not 0 <= position < width for position in group)
            for group in groups
        ):
            raise ValueError("nonlinear groups must contain unique in-range bit positions")
        self.width, self.nonlinear_groups, self.maximum_tag = width, groups, maximum_tag
        self._query: MiniZincModel | None = None

    def _pattern_constraints(self, name, pattern):
        if pattern is None:
            return ()
        if len(pattern) != self.width or any(
            value not in (0, 1, 2) and (value < 10 or value % 10 or value > self.maximum_tag)
            for value in pattern
        ):
            raise ValueError("hybrid patterns contain 0, 1, 2, or configured nonlinear tags")
        return tuple(
            f"constraint {name}[{position}] = {value};" for position, value in enumerate(pattern)
        )

    @staticmethod
    def _uniform_tag(tagged, zero, group):
        """Return ``tagged`` carrying one nonlinear tag on ``group`` while ``zero`` is zero.

        Comparing with the first position, rather than a free tag variable,
        keeps the reified formula fully determined by the boundary values.
        """

        terms = [f"{tagged}[{group[0]}] > 2"]
        terms += [f"{tagged}[{position}] = {tagged}[{group[0]}]" for position in group[1:]]
        terms += [f"{zero}[{position}] = 0" for position in group]
        return "(" + " /\\ ".join(terms) + ")"

    def cp_model(self, *, forward=None, backward=None):
        """Return the exact local hybrid incompatibility query."""

        group_count = len(self.nonlinear_groups)
        declarations = (
            f"set of int: HybridDomain = 0..2 union {{i | i in 10..{self.maximum_tag} where i mod 10 = 0}};",
            f"array[0..{self.width - 1}] of var HybridDomain: forward;",
            f"array[0..{self.width - 1}] of var HybridDomain: backward;",
            f"array[0..{self.width + group_count - 1}] of var bool: contradiction;",
        )
        constraints = [
            *self._pattern_constraints("forward", forward),
            *self._pattern_constraints("backward", backward),
        ]
        constraints.extend(
            f"constraint contradiction[{position}] <-> (forward[{position}] + backward[{position}] = 1);"
            for position in range(self.width)
        )
        constraints.extend(
            f"constraint contradiction[{self.width + number}] <-> "
            f"({self._uniform_tag('forward', 'backward', group)} \\/ "
            f"{self._uniform_tag('backward', 'forward', group)});"
            for number, group in enumerate(self.nonlinear_groups)
        )
        constraints.append(
            f"constraint exists(i in 0..{self.width + group_count - 1})(contradiction[i]);"
        )
        self._query = MiniZincModel(
            declarations,
            tuple(constraints),
            provenance=("recovered legacy hybrid middle incompatibility",),
            constraint_models=(ConstraintModelApplication(self.model_provenance),),
        )
        return self._query

    def decode_boundary(self, assignment):
        """Decode and independently validate the selected contradictions."""

        if self._query is None:
            raise ValueError("build the CP model before decoding")
        forward = tuple(int(value) for value in assignment["forward"])
        backward = tuple(int(value) for value in assignment["backward"])
        bitwise = tuple(
            position for position, values in enumerate(zip(forward, backward)) if sum(values) == 1
        )
        groups = tuple(
            number
            for number, group in enumerate(self.nonlinear_groups)
            if (
                len({forward[position] for position in group}) == 1
                and forward[group[0]] > 2
                and all(backward[position] == 0 for position in group)
            )
            or (
                len({backward[position] for position in group}) == 1
                and backward[group[0]] > 2
                and all(forward[position] == 0 for position in group)
            )
        )
        if not bitwise and not groups:
            raise ValueError("hybrid boundary contains no independently verified contradiction")
        return HybridImpossibleBoundaryResult(forward, backward, bitwise, groups)


class HybridXorCPModel:
    """Recover the legacy tagged deterministic-truncated XOR rule.

    EXAMPLES::

        >>> model = HybridXorCPModel(2)
        >>> query = model.cp_model(left=(10, 0), right=(0, 1), output=(10, 1))
        >>> query.solve
        'solve satisfy;'
    """

    model_provenance = _verified_model(
        ConstraintBackend.CP,
        "HybridXorCPModel",
        "hybrid_impossible_xor_differential",
        "legacy tagged deterministic-truncated XOR propagation",
        "10.1007/978-3-032-10536-3_6",
        "Impossible Differentials Automation: Model Generation and New Techniques",
        "section 4.2, Extended modeling of the XOR",
    )

    def __init__(self, width: int, *, maximum_tag: int = 800) -> None:
        if width < 1 or maximum_tag < 10 or maximum_tag % 10:
            raise ValueError("width must be positive and maximum_tag a positive multiple of ten")
        self.width, self.maximum_tag = width, maximum_tag
        self._query: MiniZincModel | None = None

    @staticmethod
    def propagate(left: int, right: int) -> int:
        """Return the reviewed legacy result for two hybrid symbols."""

        if left < 2 and right < 2:
            return (left + right) % 2
        if right == 0:
            return left
        if left == 0:
            return right
        return 2

    @staticmethod
    def relation_constraint(left: str, right: str, result: str) -> str:
        """Return the composable one-bit constraint for three MiniZinc terms.

        EXAMPLES::

            >>> HybridXorCPModel.relation_constraint("a", "b", "c").startswith("constraint if a < 2")
            True
        """

        return (
            f"constraint if {left} < 2 /\\ {right} < 2 then {result} = ({left} + {right}) mod 2 "
            f"elseif {right} = 0 then {result} = {left} "
            f"elseif {left} = 0 then {result} = {right} "
            f"else {result} = 2 endif;"
        )

    def cp_model(self, *, left=None, right=None, output=None):
        """Return independent per-bit tagged-XOR constraints."""

        unit_type = f"0..2 union {{i | i in 10..{self.maximum_tag} where i mod 10 = 0}}"
        declarations = (f"set of int: HybridDomain = {unit_type};",) + tuple(
            f"array[0..{self.width - 1}] of var HybridDomain: {name};"
            for name in ("left", "right", "result")
        )
        constraints: list[str] = []
        for name, pattern in (("left", left), ("right", right), ("result", output)):
            if pattern is not None:
                if len(pattern) != self.width:
                    raise ValueError("hybrid XOR patterns must match the width")
                constraints.extend(
                    f"constraint {name}[{position}] = {value};"
                    for position, value in enumerate(pattern)
                )
        constraints.extend(
            self.relation_constraint(f"left[{bit}]", f"right[{bit}]", f"result[{bit}]")
            for bit in range(self.width)
        )
        self._query = MiniZincModel(
            declarations,
            tuple(constraints),
            provenance=("recovered legacy hybrid XOR propagation",),
            constraint_models=(ConstraintModelApplication(self.model_provenance),),
        )
        return self._query

    def decode_transition(self, assignment):
        """Decode and independently re-evaluate every bit."""

        if self._query is None:
            raise ValueError("build the CP model before decoding")
        left, right, output = (
            tuple(int(value) for value in assignment[name]) for name in ("left", "right", "result")
        )
        if tuple(self.propagate(a, b) for a, b in zip(left, right)) != output:
            raise ValueError("hybrid XOR output disagrees with recovered semantics")
        return left, right, output


class HybridSBoxCPModel:
    """Recover the legacy tagged S-box abstraction for one component.

    EXAMPLES::

        >>> from claasp.primitives.block_ciphers.present import PRESENT_SBOX
        >>> model = HybridSBoxCPModel(PRESENT_SBOX, output_tag=10)
        >>> "result[0] = 10" in model.cp_model(input_pattern=(1, 0, 0, 0)).constraints[-1]
        True
    """

    model_provenance = _verified_model(
        ConstraintBackend.CP,
        "HybridSBoxCPModel",
        "hybrid_impossible_xor_differential",
        "legacy tagged S-box abstraction with exact undisturbed-bit alternative",
        "10.1007/978-3-032-10536-3_6",
        "Impossible Differentials Automation: Model Generation and New Techniques",
        "section 4.2, Data representation and Extended modeling of a bijective S-box",
    )

    def __init__(self, table, *, output_tag: int, maximum_tag: int = 800) -> None:
        self.semantics = SBoxTransitionSemantics(table)
        if output_tag < 10 or output_tag % 10 or output_tag > maximum_tag:
            raise ValueError("output_tag must be a configured positive multiple of ten")
        self.output_tag, self.maximum_tag = output_tag, maximum_tag
        self._query: MiniZincModel | None = None

    def _exact_cases(self):
        symbols = (TruncatedBit.ZERO, TruncatedBit.ONE, TruncatedBit.UNKNOWN)
        cases = []
        for values in product(symbols, repeat=self.semantics.width):
            source = TruncatedXorDifference(values)
            target = self.semantics.truncated_xor_differential(source)
            encoded = tuple(bit.encoded for bit in target.bits)
            if encoded != (2,) * self.semantics.width:
                cases.append((tuple(bit.encoded for bit in source.bits), encoded))
        return tuple(cases)

    def accepted_outputs(self, source):
        """Return every reviewed hybrid output allowed for ``source``.

        EXAMPLES::

            >>> from claasp.primitives.block_ciphers.present import PRESENT_SBOX
            >>> model = HybridSBoxCPModel(PRESENT_SBOX, output_tag=20)
            >>> model.accepted_outputs((10, 10, 10, 10))
            ((20, 20, 20, 20),)
        """

        source = tuple(int(value) for value in source)
        if len(source) != self.semantics.width:
            raise ValueError("hybrid S-box inputs must match the S-box width")
        if all(value == 0 for value in source):
            return ((0,) * self.semantics.width,)
        tagged = (self.output_tag,) * self.semantics.width
        if 1 in source:
            outputs = [tagged]
            if all(value <= 2 for value in source):
                typed = TruncatedXorDifference(
                    tuple(
                        TruncatedBit.UNKNOWN if value == 2 else TruncatedBit(str(value))
                        for value in source
                    )
                )
                exact = tuple(
                    bit.encoded for bit in self.semantics.truncated_xor_differential(typed).bits
                )
                if exact != (2,) * self.semantics.width:
                    outputs.append(exact)
            return tuple(outputs)
        if all(value > 2 and value == source[0] for value in source):
            return (tagged,)
        return ((2,) * self.semantics.width,)

    def relation_constraint(self, input_name: str, result_name: str) -> str:
        """Return the composable MiniZinc constraint for two named arrays."""

        zero = " /\\ ".join(f"{input_name}[{bit}] = 0" for bit in range(self.semantics.width))
        zero_output = " /\\ ".join(
            f"{result_name}[{bit}] = 0" for bit in range(self.semantics.width)
        )
        active = " \\/ ".join(f"{input_name}[{bit}] = 1" for bit in range(self.semantics.width))
        tagged = " /\\ ".join(
            f"{result_name}[{bit}] = {self.output_tag}" for bit in range(self.semantics.width)
        )
        same_tag = " /\\ ".join(
            [
                *(f"{input_name}[{bit}] > 2" for bit in range(self.semantics.width)),
                *(
                    f"{input_name}[{bit}] = {input_name}[0]"
                    for bit in range(1, self.semantics.width)
                ),
            ]
        )
        unknown = " /\\ ".join(f"{result_name}[{bit}] = 2" for bit in range(self.semantics.width))
        exact = " \\/ ".join(
            "("
            + " /\\ ".join(
                [
                    *(f"{input_name}[{i}] = {value}" for i, value in enumerate(source)),
                    *(f"{result_name}[{i}] = {value}" for i, value in enumerate(target)),
                ]
            )
            + ")"
            for source, target in self._exact_cases()
        )
        return (
            f"constraint if {zero} then {zero_output} elseif ({active}) then "
            f"(({tagged}) \\/ ({exact})) elseif ({same_tag}) then {tagged} "
            f"else {unknown} endif;"
        )

    def cp_model(self, *, input_pattern=None, output_pattern=None):
        """Return the tagged S-box relation with optional fixed boundaries."""

        last = self.semantics.width - 1
        declarations = (
            f"set of int: HybridDomain = 0..2 union {{i | i in 10..{self.maximum_tag} where i mod 10 = 0}};",
            f"array[0..{last}] of var HybridDomain: input;",
            f"array[0..{last}] of var HybridDomain: result;",
        )
        constraints: list[str] = []
        for name, pattern in (("input", input_pattern), ("result", output_pattern)):
            if pattern is not None:
                if len(pattern) != self.semantics.width:
                    raise ValueError("hybrid S-box patterns must match the S-box width")
                constraints.extend(
                    f"constraint {name}[{position}] = {value};"
                    for position, value in enumerate(pattern)
                )
        constraints.append(self.relation_constraint("input", "result"))
        self._query = MiniZincModel(
            declarations,
            tuple(constraints),
            provenance=("recovered legacy hybrid S-box propagation",),
            constraint_models=(ConstraintModelApplication(self.model_provenance),),
        )
        return self._query

    def decode_transition(self, assignment):
        """Decode and independently verify one accepted legacy branch."""

        if self._query is None:
            raise ValueError("build the CP model before decoding")
        source = tuple(int(value) for value in assignment["input"])
        target = tuple(int(value) for value in assignment["result"])
        if target not in self.accepted_outputs(source):
            raise ValueError("hybrid S-box output disagrees with recovered semantics")
        return source, target


__all__ = [
    "HybridImpossibleBoundaryCPModel",
    "HybridImpossibleBoundaryResult",
    "HybridSBoxCPModel",
    "HybridXorCPModel",
    "ModularAddDeterministicTruncatedCPModel",
]
