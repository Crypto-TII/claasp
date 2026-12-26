"""Truncated differential-linear table (TDLT) MiniZinc model for ARX graphs.

The model splits a Word graph into three parts. A probabilistic-truncated
XOR-differential prefix carries ``0``/``1``/``?`` differences. The first layer
of modular additions in one selected round is the middle: each addition takes
truncated input differences and produces a linear output mask, and is
feasible only when its truncated differential-linear table (TDLT) entry is
nonzero. Every component that depends on a middle addition forms the XOR-linear
suffix. Inputs other than the plaintext, and every component that depends only
on them (for example a key schedule), are fixed: zero difference in the prefix
and a constant in the suffix.
"""

from dataclasses import dataclass
from fractions import Fraction
from itertools import product

from claasp.components import Add, Constant, Identity, ModularAdd, Permutation, Rotate, Xor
from claasp.representations.constraints import (
    ConstraintBackend,
    ConstraintModelApplication,
    _unaudited_model,
)
from claasp.representations.constraints.cp.components.modular_add import (
    _PROBABILISTIC_TRUNCATED_MODADD_PREDICATE,
)
from claasp.representations.constraints.cp.model import MiniZincModel
from claasp.semantics.cryptanalysis import (
    ModularAddXorLinearSemantics,
    ProbabilisticTruncatedModularAddTransition,
    TruncatedXorDifference,
    check_probabilistic_truncated_modular_add,
)
from claasp.unit_types import BinaryExtensionField, Bit

# Largest prime P with 9 * (P - 1) inside the 32-bit range used by Gecode and
# Chuffed, so every intermediate product of the residue recursion is exact.
_RESIDUE_MODULUS = 238_609_289
_INPUT_NAME = "plaintext"
_FIXED, _TOP, _MIDDLE, _BOTTOM = "fixed", "top", "middle", "bottom"
_LINEAR_WEIGHT_SCALE = 200
_SYMBOLS = {0: "0", 1: "1", 2: "?"}


def _majority(left, right, carry):
    return (left & right) | (left & carry) | (right & carry)


def _truncated_values(value):
    return (0, 1) if value == 2 else (value,)


def _table_entry(mode, mask, state):
    """Return one row of the signed carry-pair automaton for one bit."""

    left_value, right_value = divmod(mode, 3)
    carry, other_carry = divmod(state, 2)
    row = [0, 0, 0, 0]
    for left, right, left_delta, right_delta in product(
        (0, 1), (0, 1), _truncated_values(left_value), _truncated_values(right_value)
    ):
        other_left, other_right = left ^ left_delta, right ^ right_delta
        parity = (left ^ right ^ carry) ^ (other_left ^ other_right ^ other_carry)
        following = 2 * _majority(left, right, carry) + _majority(
            other_left, other_right, other_carry
        )
        row[following] += -1 if mask and parity else 1
    return tuple(row)


_TABLE = tuple(
    tuple(tuple(_table_entry(mode, mask, state) for state in range(4)) for mask in (0, 1))
    for mode in range(9)
)


def _signed_sum(left, right, mask):
    """Sum signed parities over truncated fillings with exact integers."""

    vector = [1, 0, 0, 0]
    for index in reversed(range(len(left))):
        mode = 3 * left[index] + right[index]
        rows = _TABLE[mode][mask[index]]
        vector = [sum(vector[state] * rows[state][nxt] for state in range(4)) for nxt in range(4)]
    return sum(vector)


def _tdlt_predicate():
    flat = ",".join(
        str(value)
        for mode in _TABLE
        for mask_rows in mode
        for state_row in mask_rows
        for value in state_row
    )
    modulus = _RESIDUE_MODULUS
    return f"""
predicate tdlt_modadd_nonzero(
    array[int] of var 0..2: a,
    array[int] of var 0..2: b,
    array[int] of var 0..1: mask,
    var int: residue
) = let {{
    int: n = length(a),
    int: p = {modulus},
    array[0..8, 0..1, 0..3, 0..3] of int: table =
        array4d(0..8, 0..1, 0..3, 0..3, [{flat}]),
    array[0..n, 0..3] of var 0..p-1: vector,
    array[0..n-1, 0..3, 0..3] of var 0..p-1: term
}} in
    vector[0, 0] = 1 /\\ forall(s in 1..3)(vector[0, s] = 0) /\\
    forall(i in 0..n-1, s in 0..3, t in 0..3)(
        term[i, s, t] = (((vector[i, s]
            * table[3 * a[n-1-i] + b[n-1-i], mask[n-1-i], s, t]) mod p) + p) mod p
    ) /\\
    forall(i in 0..n-1, t in 0..3)(
        vector[i+1, t] = sum(s in 0..3)(term[i, s, t]) mod p
    ) /\\
    residue = sum(s in 0..3)(vector[n, s]) mod p /\\ residue != 0;
""".strip()


_LINEAR_MODADD_PREDICATE = r"""
predicate xor_linear_modadd(
    array[int] of var 0..1: u,
    array[int] of var 0..1: v,
    array[int] of var 0..1: w,
    array[int] of var 0..1: z
) = let { int: n = length(u) } in
    z[0] = 0 /\
    forall(k in 1..n-1)(z[k] = (z[k-1] + u[k-1] + v[k-1] + w[k-1]) mod 2) /\
    forall(k in 0..n-1)((u[k] + v[k]) mod 2 <= z[k] /\ (u[k] + w[k]) mod 2 <= z[k]);
""".strip()


@dataclass(frozen=True, slots=True)
class TruncatedDifferentialLinearModularAddTransition:
    """One modular addition from truncated input differences to an output mask.

    ``signed_sum`` is the exact TDLT entry: the sum, over every concrete
    filling of the ``?`` bits and every pair of inputs, of
    ``(-1) ** (mask . (x + y XOR (x XOR a) + (y XOR b)))``. A nonzero sum shows
    that at least one filling has a nonzero differential-linear correlation.
    ``left`` and ``right`` are the MSB-first truncated operand differences and
    ``output_mask`` is the linear mask on the sum, MSB first. Mismatched
    operand widths or a mask outside the width raise ``ValueError``.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import TruncatedXorDifference
        >>> transition = TruncatedDifferentialLinearModularAddTransition(
        ...     "modadd", TruncatedXorDifference.parse("01"),
        ...     TruncatedXorDifference.parse("0?"), 0b10)
        >>> transition.signed_sum, transition.is_possible
        (0, False)
        >>> TruncatedDifferentialLinearModularAddTransition(
        ...     "modadd", TruncatedXorDifference.parse("01"),
        ...     TruncatedXorDifference.parse("00"), 0b01).signed_sum
        -16
    """

    component_id: str
    left: TruncatedXorDifference
    right: TruncatedXorDifference
    output_mask: int

    def __post_init__(self) -> None:
        width = len(self.left.bits)
        if len(self.right.bits) != width:
            raise ValueError("TDLT operands must have equal widths")
        if (
            not isinstance(self.output_mask, int)
            or isinstance(self.output_mask, bool)
            or not 0 <= self.output_mask < 1 << width
        ):
            raise ValueError("output_mask must fit the operand width")

    @property
    def signed_sum(self) -> int:
        """Return the exact signed TDLT entry with arbitrary-precision integers."""

        width = len(self.left.bits)
        mask = tuple((self.output_mask >> (width - 1 - bit)) & 1 for bit in range(width))
        return _signed_sum(
            tuple(bit.encoded for bit in self.left.bits),
            tuple(bit.encoded for bit in self.right.bits),
            mask,
        )

    @property
    def is_possible(self) -> bool:
        """Return whether the TDLT entry is nonzero."""

        return self.signed_sum != 0


@dataclass(frozen=True, slots=True)
class TruncatedXorDifferentialLinearTrail:
    """A decoded truncated-prefix, TDLT-middle and linear-suffix characteristic.

    The objective is ``differential_weight + 2 * linear_weight``. The prefix
    weight uses the legacy probabilistic-truncated fixed-point costs (100 units
    per bit) and the middle contributes no weight: it is a feasibility
    condition, not a probability estimate. ``differences`` holds the
    ``(component_id, pattern)`` pair of every prefix component and ``masks``
    the ``(component_id, mask)`` pair of every middle and suffix component, in
    graph order. ``differential_scaled_weight`` is the sum of prefix costs and
    ``linear_weight`` the sum of suffix modular-addition correlation weights.

    EXAMPLES::

        >>> from io import StringIO
        >>> trail = TruncatedXorDifferentialLinearTrail(1, 2, (), (), (), 141, 3)
        >>> trail.weight, trail.scaled_weight
        (Fraction(741, 100), 741)
        >>> stream = StringIO()
        >>> trail.to_terminal(file=stream)
        >>> "weight: 7.41" in stream.getvalue()
        True
    """

    input_difference: int
    output_mask: int
    differences: tuple[tuple[str, TruncatedXorDifference], ...]
    middle: tuple[TruncatedDifferentialLinearModularAddTransition, ...]
    masks: tuple[tuple[str, int], ...]
    differential_scaled_weight: int
    linear_weight: int

    @property
    def scaled_weight(self) -> int:
        """Return the objective in hundredths of a bit."""

        return self.differential_scaled_weight + _LINEAR_WEIGHT_SCALE * self.linear_weight

    @property
    def weight(self) -> Fraction:
        """Return the objective ``differential + 2 * linear`` in bits."""

        return Fraction(self.scaled_weight, 100)

    def to_terminal(self, *, file=None):
        """Print the boundary values, the middle transitions and the weights."""

        print("Truncated differential-linear characteristic", file=file)
        print(f"input difference: {self.input_difference:#x}", file=file)
        print(f"output mask: {self.output_mask:#x}", file=file)
        for transition in self.middle:
            print(
                f"middle {transition.component_id}: {transition.left} + {transition.right}"
                f" -> mask {transition.output_mask:#x}",
                file=file,
            )
        print(f"differential weight: {self.differential_scaled_weight / 100}", file=file)
        print(f"linear weight: {self.linear_weight}", file=file)
        print(f"weight: {float(self.weight)}", file=file)


@dataclass(frozen=True, slots=True)
class _Plan:
    component: object
    role: str
    serial: int
    operands: tuple[tuple[tuple[str, int], ...], ...]
    width: int


class WordTruncatedXorDifferentialLinearCPModel:
    """Search TDLT differential-linear characteristics of ARX Word graphs.

    ``prefix_rounds`` rounds form the truncated prefix; the middle is the first
    layer of plaintext-dependent modular additions of the next round. A
    middle residue is computed modulo a fixed prime: a nonzero residue proves
    a nonzero TDLT entry, while an entry that is a nonzero multiple of the
    prime is missed. Optimality is therefore relative to this model.

    Plaintext-dependent components must be constants, identities,
    permutations, rotations, XORs or two-operand single-word additions modulo
    ``2^n``; others raise ``NotImplementedError``. ``prefix_rounds`` counts the
    whole prefix rounds and must leave a later round. ``input_difference`` and
    ``output_mask`` optionally fix the plaintext difference and the output
    mask, otherwise any nonzero value is allowed. An invalid partition, a
    missing plaintext input, a round without plaintext-dependent addition or a
    boundary that does not fit raises ``ValueError``.

    The model ports the TDLT composition of Bellini, Gerault, Grados, Garai
    and Peyrin, "Improved Differential-Linear Cryptanalysis for ARX Ciphers
    using a Probabilistic Truncated Approach", IACR ePrint 2026/3319. The
    prefix keeps the legacy counter-based probabilistic-truncated relation,
    whose literature status is still to be determined.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = WordTruncatedXorDifferentialLinearCPModel(ToySpeck(3), prefix_rounds=1)
        >>> model.middle_component_ids
        ('modular_add_1_1',)
        >>> query = model.cp_model()
        >>> query.solve
        'solve minimize scaled_weight;'
    """

    model_provenance = _unaudited_model(
        ConstraintBackend.CP,
        "WordTruncatedXorDifferentialLinearCPModel",
        "differential_linear",
        "probabilistic-truncated prefix, TDLT modular-add layer and XOR-linear suffix",
        "Native MiniZinc port of the CLAASP TDLT composition; the TDLT recursion is checked "
        "exhaustively on small widths, the prefix relation keeps its unresolved status.",
    )

    def __init__(self, primitive, *, prefix_rounds, input_difference=None, output_mask=None):
        rounds = len(primitive.graph.rounds)
        if (
            not isinstance(prefix_rounds, int)
            or isinstance(prefix_rounds, bool)
            or not 1 <= prefix_rounds < rounds
        ):
            raise ValueError("prefix_rounds must leave a nonempty prefix and a later round")
        if _INPUT_NAME not in primitive.graph.input_arrays:
            raise ValueError("the truncated differential-linear model needs a plaintext input")
        self.primitive = primitive
        self.prefix_rounds = prefix_rounds
        self.input_width = _width(primitive.graph.input_arrays[_INPUT_NAME].array_type)
        self.output_width = len(primitive.graph.selection_bit_sources(primitive.graph.output))
        self.input_difference = _checked_value(input_difference, self.input_width, "input")
        self.output_mask = _checked_value(output_mask, self.output_width, "output")
        self._plans = self._classify()
        self.middle_component_ids = tuple(
            plan.component.component_id for plan in self._plans.values() if plan.role == _MIDDLE
        )
        if not self.middle_component_ids:
            raise ValueError("the selected round has no plaintext-dependent modular addition")
        self._query: MiniZincModel | None = None

    def _classify(self):
        graph = self.primitive.graph
        round_of = {
            component.component_id: round_.number
            for round_ in graph.rounds
            for component in round_.components
        }
        plans: dict[str, _Plan] = {}
        for serial, component in enumerate(graph.components):
            operands = tuple(
                graph.selection_bit_sources(selection) for selection in component.inputs
            )
            sources = {source for operand in operands for source, _ in operand}
            roles = {plans[source].role for source in sources if source in plans}
            if _INPUT_NAME not in sources and roles <= {_FIXED}:
                role = _FIXED
            elif roles & {_MIDDLE, _BOTTOM}:
                role = _BOTTOM
            elif (
                isinstance(component, ModularAdd)
                and round_of.get(component.component_id) == self.prefix_rounds
            ):
                role = _MIDDLE
            else:
                role = _TOP
            width = _width(component.output_type)
            if role != _FIXED:
                _check_supported(component, operands)
            plans[component.component_id] = _Plan(component, role, serial, operands, width)
        return plans

    def _difference(self, source, bit):
        if source == _INPUT_NAME:
            return f"d_input[{bit}]"
        plan = self._plans.get(source)
        if plan is None or plan.role == _FIXED:
            return "0"
        return f"d_{plan.serial}[{bit}]"

    def cp_model(self) -> MiniZincModel:
        """Return the MiniZinc query minimizing ``100 * differential + 200 * linear``."""

        declarations = [
            _PROBABILISTIC_TRUNCATED_MODADD_PREDICATE,
            _tdlt_predicate(),
            _LINEAR_MODADD_PREDICATE,
            f"array[0..{self.input_width - 1}] of var 0..1: d_input;",
            f"array[0..{self.output_width - 1}] of var 0..1: m_output;",
            "var int: scaled_weight;",
        ]
        constraints = [
            _boundary_constraint("d_input", self.input_difference, self.input_width),
            _boundary_constraint("m_output", self.output_mask, self.output_width),
        ]
        costs: list[str] = []
        contributions: dict[tuple[str, int], list[str]] = {}
        for plan in self._plans.values():
            if plan.role == _TOP:
                self._top(plan, declarations, constraints, costs)
            elif plan.role == _MIDDLE:
                self._middle(plan, declarations, constraints)
            elif plan.role == _BOTTOM:
                self._bottom(plan, declarations, constraints, costs, contributions)
        output_sources = self.primitive.graph.selection_bit_sources(self.primitive.graph.output)
        for bit, source in enumerate(output_sources):
            contributions.setdefault(source, []).append(f"m_output[{bit}]")
        constraints.extend(self._mask_constraints(contributions))
        constraints.extend(self._middle_activity_constraints())
        constraints.append(f"constraint scaled_weight = {' + '.join(costs) or '0'};")
        self._query = MiniZincModel(
            tuple(declarations),
            tuple(constraints),
            solve="solve minimize scaled_weight;",
            constraint_models=(ConstraintModelApplication(self.model_provenance),),
        )
        return self._query

    def _top(self, plan, declarations, constraints, costs):
        name = f"d_{plan.serial}"
        declarations.append(f"array[0..{plan.width - 1}] of var 0..2: {name};")
        operands = [[self._difference(*source) for source in operand] for operand in plan.operands]
        component = plan.component
        if isinstance(component, ModularAdd):
            last = plan.width - 1
            declarations.extend(
                (
                    f"array[0..{last}] of var 0..2: carry_{plan.serial};",
                    f"array[0..{last}] of var {{0,4,9,19,41,100}}: costs_{plan.serial};",
                    f"var int: probability_{plan.serial};",
                )
            )
            constraints.extend(
                (
                    "constraint counter_based_probabilistic_truncated_modadd("
                    f"{_array(operands[0])}, {_array(operands[1])}, {name}, carry_{plan.serial}, "
                    f"costs_{plan.serial}, probability_{plan.serial});",
                    f"constraint costs_{plan.serial}[{last}] = 0;",
                )
            )
            costs.append(f"probability_{plan.serial}")
            return
        if _is_xor(component):
            for bit in range(plan.width):
                expression = operands[0][bit]
                for operand in operands[1:]:
                    expression = f"truncated_xor2({expression}, {operand[bit]})"
                constraints.append(f"constraint {name}[{bit}] = {expression};")
            return
        flat = [reference for operand in operands for reference in operand]
        for bit, index in enumerate(_structural_map(component, plan.width)):
            constraints.append(f"constraint {name}[{bit}] = {flat[index]};")

    def _middle(self, plan, declarations, constraints):
        name = f"m_{plan.serial}"
        declarations.extend(
            (
                f"array[0..{plan.width - 1}] of var 0..1: {name};",
                f"var 0..{_RESIDUE_MODULUS - 1}: residue_{plan.serial};",
            )
        )
        left, right = (
            _array([self._difference(*source) for source in operand]) for operand in plan.operands
        )
        constraints.append(
            f"constraint tdlt_modadd_nonzero({left}, {right}, {name}, residue_{plan.serial});"
        )

    def _bottom(self, plan, declarations, constraints, costs, contributions):
        name = f"m_{plan.serial}"
        declarations.append(f"array[0..{plan.width - 1}] of var 0..1: {name};")
        component = plan.component
        if isinstance(component, ModularAdd):
            operand_names = (f"v_{plan.serial}_0", f"v_{plan.serial}_1")
            carry = f"z_{plan.serial}"
            declarations.extend(
                f"array[0..{plan.width - 1}] of var 0..1: {array_name};"
                for array_name in (*operand_names, carry)
            )
            constraints.append(
                f"constraint xor_linear_modadd({name}, {operand_names[0]}, {operand_names[1]}, {carry});"
            )
            for operand, operand_name in zip(plan.operands, operand_names):
                for bit, source in enumerate(operand):
                    contributions.setdefault(source, []).append(f"{operand_name}[{bit}]")
            costs.append(f"{_LINEAR_WEIGHT_SCALE} * sum({carry})")
            return
        if _is_xor(component):
            for operand in plan.operands:
                for bit, source in enumerate(operand):
                    contributions.setdefault(source, []).append(f"{name}[{bit}]")
            return
        flat = [source for operand in plan.operands for source in operand]
        for bit, index in enumerate(_structural_map(component, plan.width)):
            contributions.setdefault(flat[index], []).append(f"{name}[{bit}]")

    def _mask_constraints(self, contributions):
        constraints = []
        for plan in self._plans.values():
            if plan.role not in (_MIDDLE, _BOTTOM):
                continue
            for bit in range(plan.width):
                terms = contributions.get((plan.component.component_id, bit), [])
                total = f"({' + '.join(terms)}) mod 2" if terms else "0"
                constraints.append(f"constraint m_{plan.serial}[{bit}] = {total};")
        for (source, bit), terms in contributions.items():
            difference = self._difference(source, bit)
            if difference == "0" or self._role(source) in (_MIDDLE, _BOTTOM):
                continue
            # A mask may only read a wire whose difference is known.
            constraints.extend(f"constraint {difference} + {term} != 3;" for term in terms)
        return constraints

    def _middle_activity_constraints(self):
        plans = [plan for plan in self._plans.values() if plan.role == _MIDDLE]
        inputs = [
            self._difference(*source)
            for plan in plans
            for operand in plan.operands
            for source in operand
        ]
        masks = " + ".join(f"sum(m_{plan.serial})" for plan in plans)
        return [f"constraint count([{', '.join(inputs)}], 1) >= 1;", f"constraint {masks} >= 1;"]

    def _role(self, source):
        plan = self._plans.get(source)
        if source == _INPUT_NAME:
            return _TOP
        return _FIXED if plan is None else plan.role

    def decode_trail(self, assignment) -> TruncatedXorDifferentialLinearTrail:
        """Decode a MiniZinc assignment and independently recheck every part.

        Prefix transitions, TDLT entries, mask branching, suffix correlations,
        both boundaries and the objective are recomputed in Python; any
        disagreement raises ``ValueError``.
        """

        if self._query is None:
            raise ValueError("build the CP model before decoding")
        differences = self._check_prefix(assignment)
        middle = self._check_middle(assignment, differences)
        masks, linear_weight = self._check_suffix(assignment, differences)
        differential = sum(
            int(assignment[f"probability_{plan.serial}"])
            for plan in self._plans.values()
            if plan.role == _TOP and isinstance(plan.component, ModularAdd)
        )
        trail = TruncatedXorDifferentialLinearTrail(
            _integer(assignment["d_input"]),
            _integer(assignment["m_output"]),
            tuple(
                (component_id, _pattern(values))
                for component_id, values in differences.items()
                if component_id != _INPUT_NAME
            ),
            middle,
            tuple(masks.items()),
            differential,
            linear_weight,
        )
        if trail.scaled_weight != int(assignment["scaled_weight"]):
            raise ValueError("inconsistent truncated differential-linear objective")
        return trail

    def _check_prefix(self, assignment):
        differences = {_INPUT_NAME: tuple(int(value) for value in assignment["d_input"])}
        if not _matches(differences[_INPUT_NAME], self.input_difference):
            raise ValueError("decoded input difference violates its boundary")

        for plan in self._plans.values():
            if plan.role != _TOP:
                continue
            operands = [
                tuple(_known(differences, *source) for source in operand)
                for operand in plan.operands
            ]
            decoded = tuple(int(item) for item in assignment[f"d_{plan.serial}"])
            if isinstance(plan.component, ModularAdd):
                transition = ProbabilisticTruncatedModularAddTransition(
                    _pattern(operands[0]),
                    _pattern(operands[1]),
                    _pattern(decoded),
                    _pattern(assignment[f"carry_{plan.serial}"]),
                    tuple(int(cost) for cost in assignment[f"costs_{plan.serial}"]),
                )
                if not check_probabilistic_truncated_modular_add(transition) or (
                    transition.scaled_weight != int(assignment[f"probability_{plan.serial}"])
                ):
                    raise ValueError("invalid probabilistic truncated modular addition")
            elif decoded != _propagate_differences(plan, operands):
                raise ValueError("invalid truncated prefix propagation")
            differences[plan.component.component_id] = decoded
        return differences

    def _check_middle(self, assignment, differences):
        transitions = []
        for plan in self._plans.values():
            if plan.role != _MIDDLE:
                continue
            left, right = (
                _pattern(_known(differences, source, bit) for source, bit in operand)
                for operand in plan.operands
            )
            transition = TruncatedDifferentialLinearModularAddTransition(
                plan.component.component_id,
                left,
                right,
                _integer(assignment[f"m_{plan.serial}"]),
            )
            residue = int(assignment[f"residue_{plan.serial}"])
            if not transition.is_possible or transition.signed_sum % _RESIDUE_MODULUS != residue:
                raise ValueError("invalid truncated differential-linear table entry")
            transitions.append(transition)
        return tuple(transitions)

    def _check_suffix(self, assignment, differences):
        if not _matches(tuple(int(bit) for bit in assignment["m_output"]), self.output_mask):
            raise ValueError("decoded output mask violates its boundary")
        received: dict[tuple[str, int], int] = {}
        linear_weight = 0
        for plan in self._plans.values():
            if plan.role != _BOTTOM:
                continue
            linear_weight += self._check_suffix_component(plan, assignment, received)
        output = self.primitive.graph.selection_bit_sources(self.primitive.graph.output)
        for source, mask in zip(output, assignment["m_output"]):
            received[source] = received.get(source, 0) ^ int(mask)
        masks = {}
        for plan in self._plans.values():
            if plan.role not in (_MIDDLE, _BOTTOM):
                continue
            component_id = plan.component.component_id
            decoded = tuple(int(bit) for bit in assignment[f"m_{plan.serial}"])
            if decoded != tuple(received.get((component_id, bit), 0) for bit in range(plan.width)):
                raise ValueError("invalid linear mask branching")
            masks[component_id] = _integer(decoded)
        for (source, bit), mask in received.items():
            if mask and self._role(source) == _TOP and differences[source][bit] == 2:
                raise ValueError("a linear mask reads an unknown difference")
        return masks, linear_weight

    @staticmethod
    def _check_suffix_component(plan, assignment, received):
        output = tuple(int(bit) for bit in assignment[f"m_{plan.serial}"])
        if isinstance(plan.component, ModularAdd):
            operand_masks = tuple(
                tuple(int(bit) for bit in assignment[f"v_{plan.serial}_{index}"])
                for index in (0, 1)
            )
            weight = sum(int(bit) for bit in assignment[f"z_{plan.serial}"])
            transition = ModularAddXorLinearSemantics(plan.width).xor_linear(
                _integer(operand_masks[0]), _integer(operand_masks[1]), _integer(output)
            )
            if transition.numerator << weight != transition.denominator:
                raise ValueError("invalid modular-addition linear correlation")
            pairs = [
                (source, mask)
                for operand, masks in zip(plan.operands, operand_masks)
                for source, mask in zip(operand, masks)
            ]
        elif _is_xor(plan.component):
            weight = 0
            pairs = [
                (source, mask) for operand in plan.operands for source, mask in zip(operand, output)
            ]
        else:
            weight = 0
            flat = [source for operand in plan.operands for source in operand]
            pairs = [
                (flat[index], mask)
                for index, mask in zip(_structural_map(plan.component, plan.width), output)
            ]
        for source, mask in pairs:
            received[source] = received.get(source, 0) ^ mask
        return weight


def _width(array_type):
    width = array_type.unit_type.encoded_bit_size
    if width is None:
        raise TypeError("the truncated differential-linear model needs fixed binary encodings")
    return width * array_type.unit_count


def _checked_value(value, width, label):
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not 0 < value < 1 << width:
        raise ValueError(f"the {label} boundary must be a nonzero integer fitting {width} bits")
    return value


def _is_xor(component):
    return isinstance(component, Xor) or (
        isinstance(component, Add)
        and isinstance(component.output_type.unit_type, (Bit, BinaryExtensionField))
    )


def _check_supported(component, operands):
    if isinstance(component, ModularAdd):
        if component.modulus is not None or component.output_type.unit_count != 1:
            raise NotImplementedError("only single-word additions modulo 2^n are supported")
        if len(operands) != 2:
            raise NotImplementedError("only two-operand modular additions are supported")
        return
    if not isinstance(component, (Constant, Identity, Permutation, Rotate)) and not _is_xor(
        component
    ):
        raise NotImplementedError(
            f"truncated differential-linear model does not support "
            f"{type(component).__name__}: {component.component_id}"
        )


def _structural_map(component, width):
    """Return, per output bit, the index of its source in the flat operands."""

    if isinstance(component, Constant):
        raise NotImplementedError("a plaintext-dependent constant is not a structural map")
    if isinstance(component, Identity):
        return tuple(range(width))
    unit = component.output_type.unit_type.encoded_bit_size
    if isinstance(component, Permutation):
        return tuple(source * unit + bit for source in component.mapping for bit in range(unit))
    amount = component.amount % unit
    if component.direction == "right":
        amount = -amount
    return tuple(
        start + (bit + amount) % unit for start in range(0, width, unit) for bit in range(unit)
    )


def _propagate_differences(plan, operands):
    if _is_xor(plan.component):
        output = []
        for bits in zip(*operands):
            output.append(2 if 2 in bits else sum(bits) % 2)
        return tuple(output)
    flat = [bit for operand in operands for bit in operand]
    return tuple(flat[index] for index in _structural_map(plan.component, plan.width))


def _known(differences, source, bit):
    return differences[source][bit] if source in differences else 0


def _array(references):
    return f"array1d(0..{len(references) - 1}, [{', '.join(references)}])"


def _boundary_constraint(name, value, width):
    if value is None:
        return f"constraint sum({name}) >= 1;"
    bits = ",".join(str((value >> (width - 1 - bit)) & 1) for bit in range(width))
    return f"constraint {name} = array1d(0..{width - 1}, [{bits}]);"


def _matches(bits, value):
    if value is None:
        return any(bits)
    return _integer(bits) == value


def _integer(bits):
    return int("".join(str(int(bit)) for bit in bits) or "0", 2)


def _pattern(values):
    return TruncatedXorDifference.parse("".join(_SYMBOLS[int(value)] for value in values))


__all__ = [
    "TruncatedDifferentialLinearModularAddTransition",
    "TruncatedXorDifferentialLinearTrail",
    "WordTruncatedXorDifferentialLinearCPModel",
]
