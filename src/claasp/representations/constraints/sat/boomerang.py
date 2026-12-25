"""Restricted legacy ARX boomerang trail search over typed graph cuts."""

from dataclasses import dataclass, replace
from fractions import Fraction

from claasp._result_presentation import PlotMixin as _PlotMixin
from claasp.components import (
    BitVectorSBox,
    Constant,
    Identity,
    ModularAdd,
    Permutation,
    Rotate,
    Xor,
)
from claasp.representations.constraints import (
    ConstraintBackend,
    ConstraintModelApplication,
    _direct_model,
    _verified_model,
)
from claasp.semantics.cryptanalysis.composed import (
    BoomerangConnectivity,
    ModularAddBoomerangAutomaton,
    SBoxBoomerangSemantics,
)
from claasp.unit_types import Word


@dataclass(frozen=True, slots=True)
class ARXBoomerangTrail(_PlotMixin):
    """Two checked outer characteristics and exact local switch probabilities.

    The outer weight excludes the middle switch, as in legacy CLAASP. Neither
    its sum nor the product of local switch probabilities is an exact
    fixed-key probability for the whole primitive.

    EXAMPLES::

        >>> ARXBoomerangTrail.__dataclass_params__.frozen
        True

    Plotting
    ~~~~~~~~

    Upper and lower characteristic weights exclude the middle switch. Local switch probabilities are separate.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> result = ARXBoomerangTrail(t, t, (), 0.0)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    upper: object
    lower: object
    switches: tuple[tuple[str, tuple[int, int, int, int], Fraction], ...]
    outer_weight: float
    model_complete: bool = False
    scope: str = "legacy restricted large-switch characteristic model"

    def to_terminal(self, *, file=None):
        """Print the outer objective and independently checked local switches."""
        from claasp.presentation import Table, TableColumn, TableRow, render_terminal_table

        rows = (
            TableRow.of("outer weight", self.outer_weight),
            TableRow.of("model complete", self.model_complete),
            TableRow.of("scope", self.scope),
        ) + tuple(TableRow.of(name, str(probability)) for name, _, probability in self.switches)
        print(
            render_terminal_table(
                Table((TableColumn("field", "Field"), TableColumn("value", "Value")), rows)
            ),
            file=file,
        )


class BoomerangSATModel:
    """Compose two exact ARX trail models with the legacy large-switch subset.

    Choose one or several independent modular additions in a round. The cuts
    must form a word-state permutation (x,y)->(x+y,y). Unsupported cuts fail
    explicitly. Key differences are zero; related-key boomerangs are excluded.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = BoomerangSATModel(ToySpeck(3), switch_round=1)
        >>> len(model.switches)
        1
        >>> model.cnf_formula(maximum_weight=4).variable_count > 0
        True
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "BoomerangSATModel",
        "boomerang",
        "legacy restricted modular-addition large-switch automaton",
        "The GPL legacy Boolean table and at-most-one-halving restriction are composed with exact outer trails; switch witnesses are checked by an independent carry/borrow count.",
    )

    def __init__(
        self,
        primitive,
        *,
        switch_round=None,
        components=None,
        input_difference=None,
        output_difference=None,
        upper_window=None,
        lower_window=None,
    ):
        from claasp.representations.constraints.sat.trails import WordXorDifferentialSATModel
        from claasp.transformations import slice_primitive

        self.primitive = primitive
        graph = primitive.graph
        self._widths = {
            name: array.array_type.unit_type.width
            for name, array in graph.input_arrays.items()
            if isinstance(array.array_type.unit_type, Word)
        }
        for component in graph.components:
            if not isinstance(
                component, (Constant, Identity, ModularAdd, Permutation, Rotate, Xor)
            ):
                raise NotImplementedError(
                    f"legacy ARX boomerang model does not support {type(component).__name__}"
                )
            if not isinstance(component.output_type.unit_type, Word):
                raise NotImplementedError("boomerang search requires a Word graph")
            self._widths[component.component_id] = component.output_type.unit_type.width
        if len(self._widths) != len(graph.input_arrays) + len(graph.components):
            raise NotImplementedError("boomerang search requires Word inputs")
        secret = set(graph.secret_inputs)
        public = [name for name in graph.input_arrays if name not in secret]
        if len(public) != 1:
            raise NotImplementedError("boomerang search needs one public state input")
        self.input_name = public[0]
        # Physical bit dependencies avoid structural joins tainting key-only data.
        dependencies = {
            c.component_id: {
                name for selection in c.inputs for name, _ in graph.selection_bit_sources(selection)
            }
            for c in graph.components
        }
        tainted = set(public)
        for component in graph.components:
            if dependencies[component.component_id] & tainted:
                tainted.add(component.component_id)
        if components is None:
            if switch_round is None:
                switch_round = len(graph.rounds) // 2
            if (
                not isinstance(switch_round, int)
                or isinstance(switch_round, bool)
                or not 0 <= switch_round < len(graph.rounds)
            ):
                raise ValueError("switch_round must name a zero-based round")
            candidates = [
                c
                for c in graph.rounds[switch_round].components
                if isinstance(c, ModularAdd) and c.component_id in tainted
            ]
            # First independent layer; subsequent additions belong to the lower trail.
            chosen = []
            descendants: set[str] = set()
            for c in graph.components:
                if dependencies[c.component_id] & descendants:
                    descendants.add(c.component_id)
                if c in candidates and c.component_id not in descendants:
                    chosen.append(c.component_id)
                    descendants.add(c.component_id)
            components = chosen
        elif switch_round is not None:
            raise ValueError("choose components or switch_round, not both")
        if isinstance(components, str):
            components = (components,)
        ids = tuple(components)
        by_id = {c.component_id: c for c in graph.components}
        if not ids or len(ids) != len(set(ids)) or any(name not in by_id for name in ids):
            raise ValueError("choose distinct modular-addition component IDs")
        selected = set(ids)
        lower: set[str] = set()
        for c in graph.components:
            name = c.component_id
            if dependencies[name] & (lower | selected):
                lower.add(name)
                if name in selected:
                    raise ValueError("middle additions must be independent")

        # Keep only ancestors of the middle layer above the cut. Independent
        # side operations stay below it, preserving each addition's right word.
        upper = set()
        pending = [source for name in ids for source in dependencies[name]]
        while pending:
            name = pending.pop()
            if name in by_id and name not in upper:
                upper.add(name)
                pending.extend(dependencies[name])
        upper.update(set(by_id) - tainted)
        lower = set(by_id) - upper - selected

        def units(selection):
            bits = graph.selection_bit_sources(selection)
            result = []
            position = 0
            while position < len(bits):
                name, bit = bits[position]
                width = self._widths[name]
                if bit % width or tuple(bits[position : position + width]) != tuple(
                    (name, bit + j) for j in range(width)
                ):
                    raise NotImplementedError("boomerang boundaries must be whole ordered words")
                result.append((name, bit // width))
                position += width
            return tuple(result)

        self._switch_units = []
        for name in ids:
            c = by_id[name]
            if (
                not isinstance(c, ModularAdd)
                or len(c.inputs) != 2
                or c.output_type.unit_count != 1
                or c.modulus not in (None, 1 << self._widths[name])
            ):
                raise NotImplementedError(
                    "middle switch needs one standard two-input modular addition"
                )
            operands = tuple(units(s) for s in c.inputs)
            if any(len(operand) != 1 for operand in operands):
                raise NotImplementedError("middle switch operands must be single words")
            self._switch_units.append((name, operands[0][0], operands[1][0]))
        pre, post = set(), set()
        for c in graph.components:
            if c.component_id not in lower | selected:
                continue
            for s in c.inputs:
                for unit in units(s):
                    if unit[0] in tainted and unit[0] not in lower | selected:
                        pre.add(unit)
                    if c.component_id in lower and unit[0] in tainted and unit[0] not in lower:
                        post.add(unit)
        if graph.output is None:
            raise ValueError("primitive needs an output")
        for unit in units(graph.output):
            if unit[0] not in lower:
                post.add(unit)
                if unit[0] not in selected:
                    pre.add(unit)
        occupied: set[tuple[str, int]] = set()
        for name, left, right in self._switch_units:
            involved = {left, right}
            if (
                len(involved) != 2
                or occupied & involved
                or left in post
                or right not in post
                or (name, 0) not in post
            ):
                raise NotImplementedError("cut is not a disjoint triangular addition permutation")
            occupied |= involved
        if post - {(name, 0) for name in ids} != pre - {left for _, left, _ in self._switch_units}:
            raise NotImplementedError("middle cut changes a non-switch state word")
        state_width = graph.input_arrays[self.input_name].array_type.encoded_bit_size
        if (
            sum(self._widths[name] for name, _ in pre) != state_width
            or sum(self._widths[name] for name, _ in post) != state_width
        ):
            raise NotImplementedError("middle cut does not preserve the public state width")
        self.switches = ids
        self.pre = tuple(sorted(pre))
        self.post = tuple(sorted(post))

        def selection(unit):
            name, position = unit
            return graph.unit_array(name).select(position)

        self.upper = slice_primitive(
            primitive, tuple(selection(unit) for unit in self.pre)
        ).primitive
        grouped: dict[str, list[int]] = {}
        for name, unit in self.post:
            grouped.setdefault(name, []).append(unit)
        ports = {name: f"switch_state_{i}" for i, name in enumerate(grouped)}
        self._ports = {
            (name, unit): (ports[name], index)
            for name, positions in grouped.items()
            for index, unit in enumerate(positions)
        }
        self.lower = slice_primitive(
            primitive,
            inputs={
                ports[name]: graph.unit_array(name).select(*positions)
                for name, positions in grouped.items()
            },
        ).primitive
        self._models = (
            WordXorDifferentialSATModel(
                self.upper,
                nonzero_input=self.input_name,
                n_window=upper_window,
                fixed_input_differences=dict.fromkeys(self.upper.graph.secret_inputs, 0)
                | ({self.input_name: input_difference} if input_difference is not None else {}),
            ),
            WordXorDifferentialSATModel(
                self.lower,
                fixed_input_differences=dict.fromkeys(self.lower.graph.secret_inputs, 0),
                output_difference=output_difference,
                n_window=lower_window,
            ),
        )
        self._formula = None

    def cnf_formula(self, *, maximum_weight=None):
        """Build the restricted search formula with an optional outer-weight bound."""
        from claasp.representations.constraints.sat._boomerang_switch import add_large_switch
        from claasp.representations.constraints.sat.quasidifferential import _BooleanBuilder

        _validate_maximum_weight(maximum_weight)
        builder = _BooleanBuilder()
        self._formulas, weights = _merge_trail_formulas(builder, self._models)
        self._weight_names = tuple(weights)

        def upper_bits(unit):
            name, index = unit
            width = self._widths[name]
            wires = self._models[0]._shared._unit_arrays[name][index * width : (index + 1) * width]
            return tuple(builder.indices["upper_" + wire] for wire in wires)

        def lower_bits(unit):
            name, index = self._ports[unit]
            width = self._widths[unit[0]]
            wires = self._models[1]._shared._unit_arrays[name][index * width : (index + 1) * width]
            return tuple(builder.indices["lower_" + wire] for wire in wires)

        self._switch_bits = []
        for name, left, right in self._switch_units:
            bits = (upper_bits(left), upper_bits(right), lower_bits((name, 0)), lower_bits(right))
            self._switch_bits.append(bits)
            add_large_switch(builder, *bits)
        self._formula = _finish_formula(
            builder, self._models, self._formulas, weights, maximum_weight, self
        )
        return self._formula

    def decode(self, assignment):
        """Check both trails, every clause and the exact local quartet counts."""
        trails, variables = _decode_trails(self, assignment)
        switches = []
        for (name, _, _), bits in zip(self._switch_units, self._switch_bits):
            values = tuple(_packed_bits(assignment, variables, vector) for vector in bits)
            entry = ModularAddBoomerangAutomaton(len(bits[0])).connectivity(*values)
            probability = Fraction(entry.count, 1 << (2 * len(bits[0])))
            if probability == 0:
                raise ValueError("legacy switch candidate has zero exact probability")
            switches.append((name, (values[0], values[1], values[2], values[3]), probability))
        weight = _outer_weight(self, assignment, trails)
        return ARXBoomerangTrail(trails[0], trails[1], tuple(switches), weight)


def _validate_maximum_weight(maximum_weight):
    if maximum_weight is not None and (
        not isinstance(maximum_weight, int)
        or isinstance(maximum_weight, bool)
        or maximum_weight < 0
    ):
        raise ValueError("maximum_weight must be a nonnegative integer")


def _merge_trail_formulas(builder, models):
    """Copy the upper and lower trail formulas into one prefixed builder."""
    formulas = tuple(model.cnf_formula() for model in models)
    weights: list[str] = []
    for prefix, formula, model in zip(("upper_", "lower_"), formulas, models):
        mapping = {
            i: builder.indices[builder.allocate(prefix + name)]
            for i, name in enumerate(formula.variables, 1)
        }
        for clause, label in zip(formula.clauses, formula.provenance):
            builder.add(
                tuple(mapping[abs(lit)] * (1 if lit > 0 else -1) for lit in clause),
                prefix + label,
            )
        # Unary lookup weights may repeat one threshold variable per weight unit.
        weights.extend(prefix + name for name in model._shared._weight_names)
    return formulas, weights


def _finish_formula(builder, models, formulas, weights, maximum_weight, model):
    """Require a nonzero returning difference and bound the outer weight."""
    from claasp.representations.constraints.sat.trails import _at_most

    output = models[1]._shared._output
    builder.add(
        tuple(builder.indices["lower_" + name] for name in output), "nonzero_boomerang_output"
    )
    if maximum_weight is not None:
        _at_most(
            weights,
            maximum_weight,
            builder.allocate,
            builder.indices,
            builder.add,
            "outer_weight_bound",
        )
    applications = tuple(a for f in formulas for a in f.constraint_models) + (
        ConstraintModelApplication(model.model_provenance, model.switches),
    )
    return replace(builder.formula(), constraint_models=applications)


def _decode_trails(model, assignment):
    """Return both checked trails and the composed formula's variable names."""
    if model._formula is None or not model._formula.is_satisfied(assignment):
        raise ValueError("invalid boomerang SAT witness")
    trails = [
        trail_model.decode_characteristic(
            {name: assignment[prefix + name] for name in formula.variables}
        )
        for prefix, trail_model, formula in zip(
            ("upper_", "lower_"), model._models, model._formulas
        )
    ]
    return trails, model._formula.variables


def _outer_weight(model, assignment, trails):
    weight = sum(int(bool(assignment[name])) for name in model._weight_names)
    if abs(weight - sum(t.total_weight for t in trails)) > 1e-8:
        raise ValueError("outer weight differs from independently checked transitions")
    return float(weight)


def _packed_bits(assignment, variables, literals):
    return sum(
        int(bool(assignment[variables[abs(literal) - 1]])) << (len(literals) - 1 - i)
        for i, literal in enumerate(literals)
    )


def _tainted_components(graph, public):
    """Return components whose physical bits depend on the public state."""
    tainted = set(public)
    for component in graph.components:
        if any(
            name in tainted
            for selection in component.inputs
            for name, _ in graph.selection_bit_sources(selection)
        ):
            tainted.add(component.component_id)
    return tainted


@dataclass(frozen=True, slots=True)
class SBoxBoomerangTrail(_PlotMixin):
    """Two checked outer characteristics joined by exact local S-box BCT entries.

    ``outer_weight`` is the upper-plus-lower characteristic weight minimized
    by the search. ``switch_weight`` adds the exact local BCT weights and
    ``total_weight`` is ``2 * outer_weight + switch_weight``. Both are
    characteristic estimates under the usual independence assumptions, not an
    exact fixed-key probability of the whole primitive.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> from claasp.semantics.cryptanalysis import SBoxBoomerangSemantics
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> entry = SBoxBoomerangSemantics((0, 2, 3, 1)).connectivity(1, 2)
        >>> trail = SBoxBoomerangTrail(t, t, (("sbox", entry),), 2.0)
        >>> (trail.switch_weight, trail.total_weight)
        (0.0, 4.0)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> trail.to_terminal(file=output)
        >>> "sbox" in output.getvalue()
        True

    Plotting
    ~~~~~~~~

    Outer characteristic weights exclude the local S-box switch weights.

    EXAMPLES::

        >>> artifact = trail.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    upper: object
    lower: object
    switches: tuple[tuple[str, BoomerangConnectivity], ...]
    outer_weight: float
    model_complete: bool = False
    scope: str = "local S-box BCT switch characteristic model"

    @property
    def switch_weight(self) -> float:
        """Return the sum of the exact local BCT weights."""
        return float(sum(entry.weight for _, entry in self.switches))

    @property
    def total_weight(self) -> float:
        """Return ``2 * outer_weight + switch_weight``."""
        return 2 * self.outer_weight + self.switch_weight

    def to_terminal(self, *, file=None):
        """Print the weights and each independently recomputed BCT entry."""
        from claasp.presentation import Table, TableColumn, TableRow, render_terminal_table

        rows = (
            TableRow.of("outer weight", self.outer_weight),
            TableRow.of("switch weight", self.switch_weight),
            TableRow.of("total weight", self.total_weight),
            TableRow.of("model complete", self.model_complete),
            TableRow.of("scope", self.scope),
        ) + tuple(
            TableRow.of(
                name,
                f"{entry.input_difference.value:#x} -> {entry.output_difference.value:#x}: "
                f"{entry.count}/{1 << entry.input_difference.width}",
            )
            for name, entry in self.switches
        )
        print(
            render_terminal_table(
                Table((TableColumn("field", "Field"), TableColumn("value", "Value")), rows)
            ),
            file=file,
        )


class SBoxBoomerangSATModel:
    """Join two exact S-box differential trails through a one-round BCT switch.

    The switch layer is the set of data-dependent bijective ``BitVectorSBox``
    components of ``switch_round`` (or the explicit ``components``). Their
    inputs must cover the whole public state: the upper trail ends at the
    S-box inputs and the lower trail starts at their outputs. Each S-box is
    connected by its exact boomerang connectivity table (Cid et al.,
    EUROCRYPT 2018, doi:10.1007/978-3-319-78375-8_22). Key differences are
    zero; related-key boomerangs are excluded.

    Raises
        ``NotImplementedError`` when the selected layer is not a full-state
        layer of independent bijective S-boxes, and ``ValueError`` for an
        invalid round or component selection.

    EXAMPLES::

        >>> from claasp.primitives import ToySPN1
        >>> model = SBoxBoomerangSATModel(ToySPN1(number_of_rounds=2), switch_round=1)
        >>> model.switches
        ('round_1_sbox_0', 'round_1_sbox_1')
        >>> model.cnf_formula(maximum_weight=4).variable_count > 0
        True
    """

    model_provenance = _verified_model(
        ConstraintBackend.SAT,
        "SBoxBoomerangSATModel",
        "boomerang",
        "exact outer S-box trails joined by excluded zero BCT entries",
        "10.1007/978-3-319-78375-8_22",
        "Boomerang Connectivity Table: A New Cryptanalysis Tool",
        "section 3.1, equation (4) and Definition 3.1",
    )

    def __init__(
        self,
        primitive,
        *,
        switch_round=None,
        components=None,
        input_difference=None,
        output_difference=None,
        upper_window=None,
        lower_window=None,
    ):
        from claasp.representations.constraints.sat.trails import WordXorDifferentialSATModel
        from claasp.transformations import slice_primitive

        graph = primitive.graph
        public = [name for name in graph.input_arrays if name not in set(graph.secret_inputs)]
        if len(public) != 1:
            raise NotImplementedError("boomerang search needs one public state input")
        self.primitive = primitive
        self.input_name = public[0]
        sboxes = _switch_sboxes(graph, public, switch_round, components)
        self.switches = tuple(component.component_id for component in sboxes)
        self._semantics = tuple(SBoxBoomerangSemantics(component.table) for component in sboxes)
        self.upper = slice_primitive(
            primitive, tuple(selection for c in sboxes for selection in c.inputs)
        ).primitive
        self.lower = slice_primitive(
            primitive, inputs={"switch_state": [c.output for c in sboxes]}
        ).primitive
        state_width = graph.input_arrays[self.input_name].array_type.encoded_bit_size
        if (
            self.input_name in self.lower.graph.input_arrays
            or any(name in self.switches for name in _component_ids(self.upper))
            or sum(semantics.width for semantics in self._semantics) != state_width
        ):
            raise NotImplementedError(
                "the S-box switch layer must be one independent full-state layer"
            )
        self._models = (
            WordXorDifferentialSATModel(
                self.upper,
                nonzero_input=self.input_name,
                n_window=upper_window,
                fixed_input_differences=dict.fromkeys(self.upper.graph.secret_inputs, 0)
                | ({self.input_name: input_difference} if input_difference is not None else {}),
            ),
            WordXorDifferentialSATModel(
                self.lower,
                fixed_input_differences=dict.fromkeys(self.lower.graph.secret_inputs, 0),
                output_difference=output_difference,
                n_window=lower_window,
            ),
        )
        self._formula = None

    def cnf_formula(self, *, maximum_weight=None):
        """Build the BCT switch formula with an optional outer-weight bound."""
        from claasp.representations.constraints.sat.quasidifferential import _BooleanBuilder

        _validate_maximum_weight(maximum_weight)
        builder = _BooleanBuilder()
        self._formulas, weights = _merge_trail_formulas(builder, self._models)
        self._weight_names = tuple(weights)
        upper = [builder.indices["upper_" + name] for name in self._models[0]._shared._output]
        lower = [
            builder.indices["lower_" + name]
            for name in self._models[1]._shared._unit_arrays["switch_state"]
        ]
        self._switch_bits = []
        start = 0
        for name, semantics in zip(self.switches, self._semantics):
            width = semantics.width
            bits = (upper[start : start + width], lower[start : start + width])
            self._switch_bits.append(bits)
            start += width
            possible = semantics.switch_counts("bct")
            for upper_input in range(1 << width):
                for lower_output in range(1 << width):
                    if (upper_input, lower_output) not in possible:
                        builder.add(
                            _excluding_clause(bits, (upper_input, lower_output), width),
                            f"bct_{name}",
                        )
        self._formula = _finish_formula(
            builder, self._models, self._formulas, weights, maximum_weight, self
        )
        return self._formula

    def decode(self, assignment):
        """Check both trails, every clause and each recomputed BCT entry."""
        trails, variables = _decode_trails(self, assignment)
        switches = []
        for name, semantics, (upper, lower) in zip(
            self.switches, self._semantics, self._switch_bits
        ):
            entry = semantics.connectivity(
                _packed_bits(assignment, variables, upper),
                _packed_bits(assignment, variables, lower),
            )
            if not entry.is_possible:
                raise ValueError("S-box switch candidate has zero BCT count")
            switches.append((name, entry))
        weight = _outer_weight(self, assignment, trails)
        return SBoxBoomerangTrail(trails[0], trails[1], tuple(switches), weight)


def _component_ids(primitive):
    return {component.component_id for component in primitive.graph.components}


def _excluding_clause(bits, values, width):
    literals = []
    for vector, value in zip(bits, values):
        for i, literal in enumerate(vector):
            literals.append(-literal if (value >> (width - 1 - i)) & 1 else literal)
    return tuple(literals)


def _switch_sboxes(graph, public, switch_round, components):
    """Return the selected data-dependent S-boxes of one switch layer."""
    if components is None:
        selected = _round_switch_sboxes(graph, public, switch_round)
    elif switch_round is not None:
        raise ValueError("choose components or switch_round, not both")
    else:
        selected = _named_switch_sboxes(graph, components)
    if not selected or not all(isinstance(c, BitVectorSBox) for c in selected):
        raise NotImplementedError("the S-box switch layer needs bit-vector S-boxes")
    return selected


def _round_switch_sboxes(graph, public, switch_round):
    """Return the data-dependent S-boxes of one zero-based round."""
    if switch_round is None:
        switch_round = len(graph.rounds) // 2
    if (
        not isinstance(switch_round, int)
        or isinstance(switch_round, bool)
        or not 0 <= switch_round < len(graph.rounds)
    ):
        raise ValueError("switch_round must name a zero-based round")
    tainted = _tainted_components(graph, public)
    return [
        c
        for c in graph.rounds[switch_round].components
        if isinstance(c, BitVectorSBox) and c.component_id in tainted
    ]


def _named_switch_sboxes(graph, components):
    """Return the components named by one ID or a sequence of distinct IDs."""
    names = (components,) if isinstance(components, str) else tuple(components)
    by_id = {c.component_id: c for c in graph.components}
    if not names or len(set(names)) != len(names) or any(n not in by_id for n in names):
        raise ValueError("choose distinct S-box component IDs")
    return [by_id[name] for name in names]


def has_sbox_switch_layer(primitive, switch_round=None, components=None):
    """Return whether the selected boomerang switch layer consists of S-boxes.

    The check only inspects component types. It lets the analysis facade
    choose between the modular-addition and the S-box switch formulation.

    EXAMPLES::

        >>> from claasp.primitives import ToySPN1, ToySpeck
        >>> has_sbox_switch_layer(ToySPN1(number_of_rounds=2), switch_round=1)
        True
        >>> has_sbox_switch_layer(ToySpeck(3), switch_round=1)
        False
    """
    graph = primitive.graph
    if components is not None:
        names = {components} if isinstance(components, str) else set(components)
        chosen = [c for c in graph.components if c.component_id in names]
        return bool(chosen) and all(isinstance(c, BitVectorSBox) for c in chosen)
    round_number = len(graph.rounds) // 2 if switch_round is None else switch_round
    if not isinstance(round_number, int) or not 0 <= round_number < len(graph.rounds):
        return False
    kinds = {type(c) for c in graph.rounds[round_number].components}
    return BitVectorSBox in kinds and ModularAdd not in kinds
