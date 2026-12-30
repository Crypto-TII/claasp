"""Differential-linear models of any ARX graph in the published SPECK form.

The model joins a differential trail over the first ``upper`` rounds, the
continuous carry recurrence over the next ``middle`` rounds, and a linear
trail over the last ``lower`` rounds. The differential and linear parts use
the mixed-integer encodings of Fu, Wang, Chen, Sun and Hu; the middle part
and the piecewise objective follow Bellini, Gérault, Grados, Makarim and
Peyrin. The objective is the published sum of the differential weight, twice
the linear weight and the piecewise approximation of the middle correlation.
"""

import re
from pathlib import Path

from claasp.components import Constant, Identity, ModularAdd, Permutation, Rotate, Shift, Xor
from claasp.representations.constraints import (
    ConstraintBackend,
    ConstraintModelApplication,
    _verified_model,
)
from claasp.representations.constraints.cp.continuous_differential import (
    ContinuousDifferentialCPModel,
)
from claasp.representations.constraints.cp.model import MiniZincModel

_WIRING = (Identity, Permutation, Rotate, Shift)

# Fu--Wang--Chen--Sun--Hu inequalities, appendix C of the published model.
_PREDICATES = (
    "predicate xor_zero(var 0..1: a, var 0..1: b, var 0..1: c, var 0..1: d) = "
    "d >= a /\\ d >= b /\\ d >= c /\\ a + b + c >= 2*d /\\ a + b + c <= 2;",
    "predicate modular_addition(var 0..1: a, var 0..1: b, var 0..1: c, var 0..1: a1, "
    "var 0..1: b1, var 0..1: c1, var 0..1: d) = "
    "b - c + d >= 0 /\\ a - b + d >= 0 /\\ -a + c + d >= 0 /\\ -a - b - c - d >= -3 /\\ "
    "a + b + c - d >= 0 /\\ -b + a1 + b1 + c1 + d >= 0 /\\ b + a1 - b1 + c1 + d >= 0 /\\ "
    "b - a1 + b1 + c1 + d >= 0 /\\ a + a1 + b1 - c1 + d >= 0 /\\ c - a1 - b1 - c1 + d >= -2 /\\ "
    "-b + a1 - b1 - c1 + d >= -2 /\\ -b - a1 + b1 - c1 + d >= -2 /\\ "
    "-b - a1 - b1 + c1 + d >= -2;",
    "predicate linear_modular_addition_bit(var 0..1: di, var 0..1: a0, var 0..1: a1, "
    "var 0..1: a2, var 0..1: di1) = "
    "di - a0 - a1 + a2 + di1 >= 0 /\\ di + a0 + a1 - a2 - di1 >= 0 /\\ "
    "di + a0 - a1 - a2 + di1 >= 0 /\\ di - a0 + a1 - a2 + di1 >= 0 /\\ "
    "di + a0 - a1 + a2 - di1 >= 0 /\\ di - a0 + a1 + a2 - di1 >= 0 /\\ "
    "a0 - di + a1 + a2 + di1 >= 0 /\\ di + a0 + a1 + a2 + di1 <= 4;",
)

# Equation (6) of the published differential-linear model: the piecewise
# secant approximation of -log2 of the middle correlation.
_SECANTS = (
    (0.001021453702391378, None, -19931.57001201849, 29.89737278555626),
    (0.004151650554233785, 0.002000001, -584.962260272084, 10.13570866882117),
    (0.01359667098324998, 0.007000001, -192.6450521799878, 8.506944714410169),
    (0.05399137458004444, 0.028000001, -50.62607129324977, 6.575959357916722),
    (0.1420480516058986, 0.121000001, -11.87410019056137, 4.483687170396419),
    (0.2463455066216964, 0.167000001, -8.613130253286352, 4.020472744461092),
    (0.595815289564374, 0.383000001, -3.761918786389538, 2.825398597919413),
    (0.998000001, 0.595815289564374, -1.444862453710759, 1.44486100812744),
)


def _secant_objective(correlation, target):
    """Return the published piecewise approximation as one MiniZinc constraint."""

    branches = []
    for upper, lower, slope, offset in _SECANTS:
        condition = f"{correlation} <= {upper!r}"
        if lower is not None:
            condition += f" /\\ {correlation} > {lower!r}"
        branches.append(f"if {condition} then {slope!r}*{correlation}+{offset!r}")
    return f"constraint {target} = " + " else".join(branches) + " else 1.0 endif;"


def _rename(lines, replacements):
    pattern = re.compile(r"\b(" + "|".join(map(re.escape, replacements)) + r")\b")
    return tuple(pattern.sub(lambda match: replacements[match.group(0)], line) for line in lines)


def _declared_names(declarations):
    names = []
    for line in declarations:
        match = re.search(r":\s*([A-Za-z_]\w*)\s*[=;]", line)
        if match is not None:
            names.append(match.group(1))
    return names


def _wiring(component, width, size):
    """Return the input bit each output bit copies, or None for a zero bit."""

    if isinstance(component, Identity):
        return list(range(size))
    if isinstance(component, Permutation):
        return [unit * width + bit for unit in component.mapping for bit in range(width)]
    amount = component.amount if component.direction == "left" else -component.amount
    rotate = isinstance(component, Rotate)
    wiring: list[int | None] = []
    for start in range(0, size, width):
        for bit in range(width):
            source = bit + amount
            if rotate:
                wiring.append(start + source % width)
            else:
                wiring.append(start + source if 0 <= source < width else None)
    return wiring


class _Values:
    """Name the bits of each component output and each read of a value."""

    def __init__(self, primitive, prefix):
        self.primitive = primitive
        self.prefix = prefix
        self.declarations: list[str] = []
        self.constraints: list[str] = []
        self.weights: list[str] = []
        self._serial = 0

    def array(self, size, name=None):
        if name is None:
            name = f"{self.prefix}_t{self._serial}"
            self._serial += 1
        self.declarations.append(f"array[0..{size - 1}] of var 0..1: {name};")
        return tuple(f"{name}[{bit}]" for bit in range(size))

    def reads(self):
        """Return the ordered bit sources of every component input selection."""

        graph = self.primitive.graph
        edges = []
        for component in graph.components:
            for index, selection in enumerate(component.inputs):
                edges.append((component, index, graph.selection_bit_sources(selection)))
        return edges


def _runs(bits):
    """Split ordered bit sources into one run for each contiguous source."""

    runs: list[list] = []
    for source, bit in bits:
        if runs and runs[-1][-1][0] == source and runs[-1][-1][1] + 1 == bit:
            runs[-1].append((source, bit))
        else:
            runs.append([(source, bit)])
    return runs


def _value_key(bits):
    sources = {source for source, _ in bits}
    if len(sources) != 1:
        raise NotImplementedError("differential-linear models need word-aligned reads")
    (source,) = sources
    positions = [bit for _, bit in bits]
    if positions != list(range(positions[0], positions[0] + len(positions))):
        raise NotImplementedError("differential-linear models need contiguous reads")
    return source, positions[0], len(positions)


class WordDifferentialLinearCPModel:
    """Build the published differential-linear model of any ARX graph.

    ``split`` is ``(upper, middle, lower)`` with positive round counts summing
    to the number of rounds. The primitive is first stripped of its key
    schedule, so the model is the single-key distinguisher of the published
    formulation. ``upper_maximum_weight`` bounds the differential weight and
    ``lower_maximum_weight`` twice the linear weight.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> model = WordDifferentialLinearCPModel(Speck(number_of_rounds=7), split=(2, 2, 3))
        >>> model.cp_model().solve.startswith("solve")
        True
    """

    model_provenance = _verified_model(
        ConstraintBackend.CP,
        "WordDifferentialLinearCPModel",
        "continuous_differential_linear",
        "published differential, continuous and linear composition over any ARX graph",
        "10.1007/978-3-031-30872-7_10",
        "Fully Automated Differential-Linear Attacks Against ARX Ciphers",
        "section 2.3, Propositions 1--4; section 3, equations (3)--(6); appendix C",
    )

    def __init__(self, primitive, *, split, upper_maximum_weight=None, lower_maximum_weight=None):
        from claasp.transformations import remove_key_schedule

        if (
            not isinstance(split, tuple)
            or len(split) != 3
            or any(
                not isinstance(part, int) or isinstance(part, bool) or part < 1 for part in split
            )
        ):
            raise ValueError("split must be three positive round counts")
        if sum(split) != len(primitive.graph.rounds):
            raise ValueError(f"split must cover the {len(primitive.graph.rounds)} primitive rounds")
        self.primitive = primitive
        self.split = split
        self.upper_maximum_weight = upper_maximum_weight
        self.lower_maximum_weight = lower_maximum_weight
        base = (
            remove_key_schedule(primitive, keep_round_key_injection=False).primitive
            if primitive.graph.secret_inputs
            else primitive
        )
        if base.graph.secret_inputs:
            raise ValueError("the key schedule must be removable to model one fixed key")
        public = tuple(base.graph.input_arrays)
        if len(public) != 1:
            raise ValueError("the key-free graph must have exactly one input")
        self.graph_input = public[0]
        upper, middle, _ = split
        self.upper_graph = _round_slice(base, 0, upper)
        self.middle_graph = _round_slice(base, upper, upper + middle)
        self.lower_graph = _round_slice(base, upper + middle, len(base.graph.rounds))
        width = self.middle_graph.graph.output.array_type.encoded_bit_size
        self.middle = ContinuousDifferentialCPModel(
            self.middle_graph,
            {name: (None,) * width for name in self.middle_graph.graph.input_arrays},
            maximize=False,
        )
        self._query: MiniZincModel | None = None

    def _differential(self):
        """Return the forward differential relations of the upper rounds."""

        graph = self.upper_graph.graph
        model = _Values(self.upper_graph, "diff")
        bits: dict[str, tuple[str, ...]] = {}
        for name, array in graph.input_arrays.items():
            bits[name] = model.array(array.array_type.encoded_bit_size, f"diff_{name}")
        for component in graph.components:
            operands = [
                [bits[source][bit] for source, bit in graph.selection_bit_sources(selection)]
                for selection in component.inputs
            ]
            output = model.array(
                component.output_type.encoded_bit_size, f"diff_{component.component_id}"
            )
            self._difference_component(model, component, operands, output)
            bits[component.component_id] = output
        model.constraints.append(f"constraint sum([{', '.join(bits[self.graph_input])}]) >= 1;")
        self._upper_output = [
            bits[source][bit] for source, bit in graph.selection_bit_sources(graph.output)
        ]
        return model

    def _difference_component(self, model, component, operands, output):
        """State the forward difference relation of one component."""

        size = component.output_type.encoded_bit_size
        width = component.output_type.unit_type.encoded_bit_size
        if isinstance(component, Constant):
            model.constraints.extend(f"constraint {ref} = 0;" for ref in output)
            return
        if isinstance(component, _WIRING):
            concatenated = [bit for operand in operands for bit in operand]
            for ref, source in zip(output, _wiring(component, width, size)):
                model.constraints.append(
                    f"constraint {ref} = "
                    + ("0;" if source is None else f"{concatenated[source]};")
                )
            return
        if isinstance(component, Xor):
            self._difference_xor(model, operands, output, size)
            return
        if isinstance(component, ModularAdd) and len(operands) == 2:
            self._difference_addition(model, operands, output, width, size)
            return
        raise NotImplementedError(f"no differential-linear relation for {type(component).__name__}")

    @staticmethod
    def _difference_xor(model, operands, output, size):
        """Fold the operand differences of one XOR onto its output."""

        previous = operands[0]
        for other in operands[1:]:
            target = output if other is operands[-1] else model.array(size)
            dummy = model.array(size)
            for index in range(size):
                model.constraints.append(
                    f"constraint xor_zero({previous[index]}, {other[index]}, "
                    f"{target[index]}, {dummy[index]});"
                )
            previous = target

    @staticmethod
    def _difference_addition(model, operands, output, width, size):
        """State the Lipmaa--Moriai relation and its weight for one addition."""

        left, right = operands
        for start in range(0, size, width):
            carry = model.array(1)
            weights = model.array(width - 1)
            model.weights.extend(weights)
            for bit in range(width - 1):
                index = start + bit
                model.constraints.append(
                    f"constraint modular_addition({left[index + 1]}, {right[index + 1]}, "
                    f"{output[index + 1]}, {left[index]}, {right[index]}, "
                    f"{output[index]}, {weights[bit]});"
                )
            # The least significant bit takes no carry, so it only XORs.
            last = start + width - 1
            model.constraints.append(
                f"constraint xor_zero({left[last]}, {right[last]}, {output[last]}, {carry[0]});"
            )

    def _linear(self):
        """Return the backward linear relations of the lower rounds."""

        graph = self.lower_graph.graph
        model = _Values(self.lower_graph, "lin")
        consumers: dict[tuple, list[tuple]] = {}
        for component, index, source_bits in model.reads():
            consumers.setdefault(_value_key(source_bits), []).append((component, index))
        # The graph output reads its sources just like any other consumer.
        output_keys = []
        for run in _runs(graph.selection_bit_sources(graph.output)):
            key = _value_key(run)
            output_keys.append(key)
            consumers.setdefault(key, []).append(("output", len(output_keys)))
        produced: dict[str, tuple[str, ...]] = {}
        for name, array in graph.input_arrays.items():
            produced[name] = model.array(array.array_type.encoded_bit_size, f"lin_{name}")
        for component in reversed(graph.components):
            produced[component.component_id] = model.array(
                component.output_type.encoded_bit_size, f"lin_{component.component_id}"
            )
        reads: dict[tuple, tuple[str, ...]] = {}
        for key, readers in consumers.items():
            for reader in readers:
                reads[(reader, key)] = model.array(key[2], f"lin_read_{len(reads)}")
            self._fork(model, key, readers, produced, reads)
        for component in graph.components:
            self._linear_component(model, component, produced, reads, graph)
        (entry,) = graph.input_arrays
        self._lower_input = list(produced[entry])
        self._lower_output = [
            bit
            for position, key in enumerate(output_keys, start=1)
            for bit in reads[(("output", position), key)]
        ]
        return model

    def _fork(self, model, key, readers, produced, reads):
        """Split one produced value into the masks of its readers."""

        source, start, length = key
        if source not in produced:
            return
        whole = produced[source][start : start + length]
        chain = list(whole)
        parts = [reads[(reader, key)] for reader in readers]
        if len(parts) == 1:
            model.constraints.extend(
                f"constraint {part} = {ref};" for part, ref in zip(parts[0], chain)
            )
            return
        previous = chain
        for index, part in enumerate(parts[:-1]):
            target = parts[-1] if index == len(parts) - 2 else model.array(length)
            dummy = model.array(length)
            for bit in range(length):
                model.constraints.append(
                    f"constraint xor_zero({previous[bit]}, {part[bit]}, "
                    f"{target[bit]}, {dummy[bit]});"
                )
            previous = target

    def _linear_component(self, model, component, produced, reads, graph):
        size = component.output_type.encoded_bit_size
        width = component.output_type.unit_type.encoded_bit_size
        output = produced[component.component_id]
        operands = []
        for index, selection in enumerate(component.inputs):
            key = _value_key(graph.selection_bit_sources(selection))
            operands.append(list(reads[((component, index), key)]))
        if isinstance(component, Constant):
            return
        if isinstance(component, _WIRING):
            concatenated = [bit for operand in operands for bit in operand]
            for ref, source in zip(output, _wiring(component, width, size)):
                if source is None:
                    model.constraints.append(f"constraint {ref} = 0;")
                else:
                    model.constraints.append(f"constraint {concatenated[source]} = {ref};")
            return
        if isinstance(component, Xor):
            for operand in operands:
                model.constraints.extend(f"constraint {a} = {b};" for a, b in zip(operand, output))
            return
        if isinstance(component, ModularAdd) and len(operands) == 2:
            self._mask_addition(model, operands, output, width, size)
            return
        raise NotImplementedError(f"no differential-linear relation for {type(component).__name__}")

    def _compile(self, solver, executable, *, rational=False):
        """Flatten the generated model for one MiniZinc solver target."""

        from subprocess import run
        from tempfile import TemporaryDirectory

        source = self.cp_model().source()
        if rational:
            # FlatZinc 2.9 encodes >0 as a machine-float lower bound, so the
            # strict comparison is restated in the SMT query instead.
            source = source.replace(MPS_DROPPED, "")
        with TemporaryDirectory(prefix="claasp-dl-") as directory:
            root = Path(directory)
            (root / "model.mzn").write_text(source, encoding="utf-8")
            target = root / "model.fzn"
            result = run(
                [
                    executable,
                    "--compile",
                    "-O0",
                    "--solver",
                    solver,
                    "--output-fzn-to-file",
                    str(target),
                    "model.mzn",
                ],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
            if result.returncode:
                raise RuntimeError(f"MiniZinc compilation failed: {result.stderr.strip()}")
            return target.read_text(encoding="utf-8")

    def quadratic_flatzinc(self, *, solver, executable="minizinc"):
        """Compile native quadratic input for MiniZinc's Gurobi or SCIP driver."""

        if solver not in ("gurobi", "scip"):
            raise ValueError("quadratic FlatZinc targets Gurobi or SCIP")
        return self._compile(solver, executable)

    def smt_threshold(self, maximum_weight, *, executable="minizinc"):
        """Interpret flattened decimals as exact rationals and bound the objective."""

        from claasp.representations.constraints._speck_dl_flatzinc import _threshold

        return _threshold(
            self._compile("gecode", executable, rational=True),
            maximum_weight,
            positive_correlation=True,
        )

    def quadratic_mps(self, *, executable="minizinc"):
        """Serialize the numerical MIQCP as Gurobi or SCIP MPS without solving."""

        from claasp.representations.constraints._speck_dl_mps import _native_mps

        return _native_mps(self.quadratic_flatzinc(solver="scip", executable=executable))

    def differential_query(self) -> MiniZincModel:
        """Return the upper differential relations as a standalone model."""

        part = self._differential()
        return self._part_query(part, "differential_weight", part.weights)

    def linear_query(self) -> MiniZincModel:
        """Return the lower linear relations as a standalone model."""

        part = self._linear()
        constraints = (
            *part.constraints,
            f"constraint sum([{', '.join(self._lower_input)}]) >= 1;",
        )
        part.constraints = list(constraints)
        return self._part_query(part, "linear_weight", part.weights)

    def _part_query(self, part, name, weights):
        total = " + ".join(weights) or "0"
        return MiniZincModel(
            (*_PREDICATES, *part.declarations, f"var int: {name} = {total};"),
            tuple(part.constraints),
            f"solve minimize {name};",
            outputs=(f'output ["{name} = \\({name})\\n"];',),
            provenance=("mixed-integer differential or linear relations",),
            constraint_models=(ConstraintModelApplication(self.model_provenance),),
        )

    @staticmethod
    def _mask_addition(model, operands, output, width, size):
        """State the published mask chain and its weight for one addition."""

        for start in range(0, size, width):
            carries = model.array(width + 1)
            model.weights.extend(carries[:width])
            model.constraints.append(f"constraint {carries[0]} = 0;")
            for bit in range(width):
                # The mask chain runs in word-bit order from index zero.
                index = start + bit
                model.constraints.append(
                    f"constraint linear_modular_addition_bit({carries[bit]}, "
                    f"{output[index]}, {operands[0][index]}, {operands[1][index]}, "
                    f"{carries[bit + 1]});"
                )

    def cp_model(self) -> MiniZincModel:
        """Return the complete MiniZinc differential-linear model."""

        upper = self._differential()
        lower = self._linear()
        middle_query = self.middle.minizinc_model()
        names = {name: f"mid_{name}" for name in _declared_names(middle_query.declarations)}
        names["correlation"] = "diffLin_corr"
        middle_declarations = _rename(middle_query.declarations, names)
        middle_constraints = _rename(
            tuple(line for line in middle_query.constraints if "sum([bool2int" not in line), names
        )
        inputs = self.middle.input_variables
        middle_bits = [
            f"mid_{inputs[name]}[{bit}]"
            for name, array in self.middle_graph.graph.input_arrays.items()
            for bit in range(array.array_type.encoded_bit_size)
        ]
        links = [
            f"constraint {value} = if {difference} = 0 then -1.0 else 1.0 endif;"
            for value, difference in zip(middle_bits, self._upper_output)
        ]
        links.extend(
            f"constraint mid_output_mask[{bit}] = ({mask} = 1);"
            for bit, mask in enumerate(self._lower_input)
        )
        links.append(f"constraint sum([{', '.join(self._lower_input)}]) >= 1;")
        links.append("constraint diffLin_corr != 0.0;")
        objective = [
            "var 0.0..31.0: diffLin_complement;",
            "var int: differential_weight = " + (" + ".join(upper.weights) or "0") + ";",
            "var int: linear_weight = " + (" + ".join(lower.weights) or "0") + ";",
        ]
        bounds = []
        if self.upper_maximum_weight is not None:
            bounds.append(f"constraint differential_weight <= {int(self.upper_maximum_weight)};")
        if self.lower_maximum_weight is not None:
            bounds.append(f"constraint 2 * linear_weight <= {int(self.lower_maximum_weight)};")
        self._query = MiniZincModel(
            (
                *_PREDICATES,
                *upper.declarations,
                *lower.declarations,
                *middle_declarations,
                *objective,
            ),
            (
                *upper.constraints,
                *lower.constraints,
                *middle_constraints,
                *links,
                _secant_objective("diffLin_corr", "diffLin_complement"),
                *bounds,
            ),
            "solve minimize diffLin_complement + differential_weight + 2 * linear_weight;",
            middle_query.includes,
            (
                'output ["differential_weight = \\(differential_weight)\\n", '
                '"linear_weight = \\(linear_weight)\\n", '
                '"diffLin_corr = \\(diffLin_corr)\\n"];',
            ),
            (
                "mixed-integer differential and linear relations",
                "continuous carry recurrence in the middle rounds",
                "published piecewise correlation objective",
            ),
            constraint_models=(
                ConstraintModelApplication(self.model_provenance),
                *middle_query.constraint_models,
            ),
        )
        return self._query


MPS_DROPPED = "constraint diffLin_corr != 0.0;"


def _round_slice(primitive, start, stop):
    """Return the rounds ``start`` to ``stop`` as a primitive of their own."""

    from claasp.transformations import slice_primitive

    graph = primitive.graph
    published = dict(graph.round_output_boundaries)
    for boundary in (start - 1, stop - 1):
        if boundary >= 0 and boundary not in published:
            raise ValueError(f"the primitive does not publish its state after round {boundary}")
    outputs = graph.output if stop == len(graph.rounds) else published[stop - 1]
    inputs = None if start == 0 else {"state": _state_outputs(primitive, start - 1)}
    return slice_primitive(
        primitive, outputs, inputs=inputs, family_name=f"{primitive.family_name}_r{start}_{stop}"
    ).primitive


def _state_outputs(primitive, boundary):
    """Return the component outputs carrying the published state after a round."""

    graph = primitive.graph
    by_id = {component.component_id: component for component in graph.components}
    order: list[str] = []
    for selection in dict(graph.round_output_boundaries)[boundary]:
        for source, _ in graph.selection_bit_sources(selection):
            if not order or order[-1] != source:
                order.append(source)
    if any(source not in by_id for source in order):
        raise ValueError("the published round state must come from component outputs")
    return tuple(by_id[source].output for source in order)


__all__ = ["WordDifferentialLinearCPModel"]
