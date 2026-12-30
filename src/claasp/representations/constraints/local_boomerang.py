"""Local boomerang models of any ARX graph, with portable MPS and SMT exports.

The model joins an upper XOR-differential trail over the first
``upper + middle`` rounds and a lower trail over the last ``middle + lower``
rounds. Every two-operand modular addition of the middle rounds becomes a
local switch: one middle round uses the BCT, two middle rounds use the UBCT
for the first and the LBCT for the second. The score, in hundredths of one
bit, is twice the outer differential weights plus the capped switch
approximation of the legacy CLAASP local model.
"""

from dataclasses import dataclass
from fractions import Fraction
from importlib.resources import files
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from claasp.components import Constant, ModularAdd, Xor
from claasp.representations.constraints._local_boomerang_mps import _linearize, _read_mps
from claasp.representations.constraints.cp._hybrid_graph import _wiring
from claasp.representations.constraints.cp.model import MiniZincModel

_SWITCHES = {1: ("bct",), 2: ("ubct", "lbct")}
_ZERO = "0"


def _number(value):
    fraction = Fraction(value)
    numerator = abs(fraction.numerator)
    body = (
        str(numerator) if fraction.denominator == 1 else f"(/ {numerator} {fraction.denominator})"
    )
    return f"(- {body})" if fraction < 0 else body


def _affine(terms, names):
    products = [f"(* {_number(value)} {names[name]})" for name, value in terms.items()]
    return f"(+ {' '.join(products)})" if len(products) > 1 else next(iter(products), "0")


def _smt(source, maximum_weight):
    blocks, quadratic, rows, linear, rhs, integers, limits = _read_mps(source)
    if quadratic:
        raise ValueError("SMT thresholds require the disaggregated linear model")
    columns = dict.fromkeys(line.split()[0] for line in blocks["COLUMNS"] if "'MARKER'" not in line)
    names = {column: f"x{number}" for number, column in enumerate(columns)}
    lines = ["(set-logic QF_LIRA)"]
    row_operator = {"L": "<=", "G": ">=", "E": "="}
    for column, name in names.items():
        domain = "Int" if column in integers else "Real"
        lines.append(f"(declare-fun {name} () {domain})")
        if column in integers and column not in limits:
            raise ValueError(f"integer column lacks an explicit MPS bound: {column}")
        lower, upper = limits.get(column, (0, None))
        lines.append(f"(assert (<= {_number(lower)} {name}))")
        if upper is not None:
            lines.append(f"(assert (<= {name} {_number(upper)}))")
    objectives = [row for row, sense in rows.items() if sense == "N"]
    if len(objectives) != 1 or rhs.get(objectives[0], 0) != 0:
        raise ValueError("expected one objective without MPS objective offset")
    for row, sense in rows.items():
        if sense != "N":
            lines.append(
                f"(assert ({row_operator[sense]} {_affine(linear[row], names)} {_number(rhs.get(row, 0))}))"
            )
    # The objective is in hundredths of one bit.
    lines.append(
        f"(assert (<= {_affine(linear[objectives[0]], names)} {_number(100 * Fraction(maximum_weight))}))"
    )
    return "\n".join((*lines, "(check-sat)", ""))


def _compile_mps(source, executable):
    from claasp.representations.constraints._speck_dl_mps import _native_mps

    with TemporaryDirectory(prefix="claasp-local-boomerang-") as directory:
        root = Path(directory)
        model = root / "local.mzn"
        target = root / "local.fzn"
        model.write_text(source, encoding="utf-8")
        completed = run(
            [
                executable,
                "--compile",
                "-O0",
                "--solver",
                "scip",
                "--output-fzn-to-file",
                str(target),
                str(model),
            ],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode:
            raise RuntimeError(f"MiniZinc compilation failed: {completed.stderr.strip()}")
        return _native_mps(target.read_text(encoding="utf-8"))


class LocalBoomerangMPS:
    """Export one local boomerang MIQCP, its exact MILP, and rational SMT thresholds.

    ``source_mps`` is the SCIP MPS export of a local boomerang model, such as
    :meth:`LocalBoomerangModel.mps` returns. Each probability times table
    entry product is disaggregated exactly in :meth:`linear_mps`.

    EXAMPLES::

        >>> from claasp.representations.constraints.local_boomerang import LocalBoomerangMPS
        >>> LocalBoomerangMPS("NAME empty\\nENDATA\\n")
        Traceback (most recent call last):
        ...
        ValueError: the MPS source has no quadratic switch rows
    """

    def __init__(self, source_mps):
        _, products, *_ = _read_mps(source_mps)
        if not products:
            raise ValueError("the MPS source has no quadratic switch rows")
        self._source = source_mps
        self._linear = _linearize(source_mps)
        self.product_count = len(products)

    def quadratic_mps(self):
        """Return the original SCIP/Gurobi quadratic MPS text."""
        return self._source

    def linear_mps(self):
        """Return MPS with each probability times table entry disaggregated."""
        return self._linear

    def smt_threshold(self, maximum_weight):
        """Export a rational Z3 threshold in bits for the same objective."""
        return _smt(self._linear, maximum_weight)


def _word_width(component):
    width = component.output_type.unit_type.encoded_bit_size
    if width is None:
        raise NotImplementedError("local switches need fixed-width words")
    return width


@dataclass(frozen=True, slots=True)
class _Switch:
    kind: str
    component: ModularAdd
    width: int


class _Half:
    """Bit-level XOR-difference relations of one side of the local model."""

    def __init__(self, model, prefix, rounds, weighted, boundary):
        self.model = model
        self.prefix = prefix
        self.rounds = rounds
        self.weighted = weighted
        self.boundary = boundary
        self.inputs: list[str] = []
        self.arrays: list[str] = []
        self.declarations: list[str] = []
        self.constraints: list[str] = []
        self.weights: list[str] = []

    def ref(self, source, bit):
        model = self.model
        if source in model.zero:
            return _ZERO
        if (source, bit) in self.boundary:
            return self.boundary[(source, bit)]
        if source in model.public and not self.boundary:
            return f"{self.prefix}_{source}[{bit}]"
        if model.round_of.get(source) in self.rounds:
            return f"{self.prefix}_{source}[{bit}]"
        raise ValueError(
            f"the {self.prefix} trail reads {source} outside its rounds; the lower trail must "
            "be computable from the state after the upper rounds and the secret inputs"
        )

    def bits(self, selection):
        graph = self.model.primitive.graph
        return [self.ref(source, bit) for source, bit in graph.selection_bit_sources(selection)]

    def operands(self, component):
        return [self.bits(selection) for selection in component.inputs]

    def output(self, component):
        size = self.model.size(component)
        return [f"{self.prefix}_{component.component_id}[{bit}]" for bit in range(size)]

    def build(self):
        for name in self.model.public if not self.boundary else ():
            size = self.model.primitive.graph.input_arrays[name].array_type.encoded_bit_size
            self.inputs.append(f"array[0..{size - 1}] of var 0..1: {self.prefix}_{name};")
            self.arrays.append(f"{self.prefix}_{name}")
        for round_number in self.rounds:
            for component in self.model.primitive.graph.rounds[round_number].components:
                if component.component_id not in self.model.zero:
                    self._component(component, round_number in self.weighted)

    def _component(self, component, weighted):
        size = self.model.size(component)
        self.declarations.append(
            f"array[0..{size - 1}] of var 0..1: {self.prefix}_{component.component_id};"
        )
        self.arrays.append(f"{self.prefix}_{component.component_id}")
        output = self.output(component)
        operands = self.operands(component)
        if isinstance(component, ModularAdd):
            self._modular_add(component, operands, output, weighted)
            return
        if isinstance(component, Xor):
            for bit, target in enumerate(output):
                terms = [operand[bit] for operand in operands]
                self.constraints.append(f"constraint {target} = ({' + '.join(terms)}) mod 2;")
            return
        concatenated = [bit for operand in operands for bit in operand]
        wiring = _wiring(component, len(concatenated))
        if wiring is None:
            raise NotImplementedError(
                f"no local boomerang differential relation for {type(component).__name__}"
            )
        for target, source in zip(output, wiring):
            value = _ZERO if source is None else concatenated[source]
            self.constraints.append(f"constraint {target} = {value};")

    def _modular_add(self, component, operands, output, weighted):
        if len(operands) != 2:
            raise NotImplementedError("local boomerang models need two-operand modular additions")
        width = component.output_type.unit_type.encoded_bit_size
        for unit in range(component.output_type.unit_count):
            window = slice(unit * width, (unit + 1) * width)
            left, right, target = operands[0][window], operands[1][window], output[window]
            name = f"{self.prefix}_{component.component_id}_{unit}"
            shifted = [
                (left[j + 1], right[j + 1], target[j + 1]) if j + 1 < width else None
                for j in range(width)
            ]
            # Stated as explicit equalities: MiniZinc 2.8 cannot decompose
            # all_equal over a comprehension of var integers.
            equal = ", ".join(
                "1"
                if triple is None
                else f"bool2int({triple[0]} = {triple[1]} /\\ {triple[1]} = {triple[2]})"
                for triple in shifted
            )
            self.declarations.append(
                f"array[0..{width - 1}] of var 0..1: eq_{name} = array1d(0..{width - 1}, [{equal}]);"
            )
            for j, triple in enumerate(shifted):
                carry = _ZERO if triple is None else triple[0]
                self.constraints.append(
                    f"constraint eq_{name}[{j}] = 1 -> "
                    f"({left[j]} + {right[j]} + {target[j]}) mod 2 = {carry};"
                )
            self.declarations.append(
                f"var 0..{100 * width}: p_{name} = 100 * ({width} - sum(eq_{name}));"
            )
            if weighted:
                self.weights.append(f"p_{name}")


class LocalBoomerangModel:
    """Build the local boomerang model of any ARX graph for one round split.

    ``split`` is ``(upper, middle, lower)`` with positive round counts summing
    to the number of rounds and ``middle`` equal to 1 or 2. The upper trail
    starts from a nonzero ``nonzero_input`` difference (by default the only
    public input), the lower trail starts from the state after ``upper``
    rounds and ends in a nonzero output difference, and secret inputs keep a
    zero difference. Rotations, shifts, permutations, XORs, constants and
    two-operand modular additions are supported.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> from claasp.representations.constraints.local_boomerang import LocalBoomerangModel
        >>> model = LocalBoomerangModel(Speck(number_of_rounds=4), split=(2, 1, 1))
        >>> [(switch.kind, switch.component.component_id) for switch in model.switches]
        [('bct', 'modular_add_2_1')]
        >>> model.cp_model().solve
        'solve minimize weight;'
    """

    def __init__(self, primitive, *, split, nonzero_input=None):
        graph = primitive.graph
        if (
            not isinstance(split, tuple)
            or len(split) != 3
            or any(
                not isinstance(part, int) or isinstance(part, bool) or part < 1 for part in split
            )
        ):
            raise ValueError("split must be three positive round counts")
        if sum(split) != len(graph.rounds):
            raise ValueError(f"split must cover the {len(graph.rounds)} primitive rounds")
        if split[1] not in _SWITCHES:
            raise ValueError("local switch tables cover one or two middle rounds")
        secret = frozenset(graph.secret_inputs)
        public = tuple(name for name in graph.input_arrays if name not in secret)
        if nonzero_input is None:
            if len(public) != 1:
                raise ValueError("nonzero_input must name one of several public inputs")
            nonzero_input = public[0]
        if nonzero_input not in public:
            raise ValueError("nonzero_input must name a public input")
        self.primitive = primitive
        self.split = split
        self.nonzero_input = nonzero_input
        self.public = public
        self.round_of = {
            component.component_id: number
            for number, rnd in enumerate(graph.rounds)
            for component in rnd.components
        }
        self.zero = self._zero_sources(secret)
        self.switches = self._switches()
        self.switch_terms: tuple[tuple[tuple[str, ...], ...], ...] = ()
        self._query: MiniZincModel | None = None

    def size(self, component):
        return component.output_type.encoded_bit_size

    def _zero_sources(self, secret):
        graph = self.primitive.graph
        zero = set(secret)
        for component in graph.components:
            sources = {
                source
                for selection in component.inputs
                for source, _ in graph.selection_bit_sources(selection)
            }
            if isinstance(component, Constant) or sources <= zero:
                zero.add(component.component_id)
        return frozenset(zero)

    def _switches(self):
        upper, middle, _ = self.split
        switches = []
        for offset, kind in enumerate(_SWITCHES[middle]):
            found = [
                _Switch(kind, component, _word_width(component))
                for component in self.primitive.graph.rounds[upper + offset].components
                if isinstance(component, ModularAdd) and component.component_id not in self.zero
            ]
            if not found:
                raise ValueError(
                    f"middle round {upper + offset} has no modular addition on the data path"
                )
            if any(item.component.output_type.unit_count != 1 for item in found):
                raise NotImplementedError("local switches need one-word modular additions")
            self._require_parallel(upper + offset, {item.component.component_id for item in found})
            switches.extend(found)
        return tuple(switches)

    def _require_parallel(self, round_number, additions):
        """Reject a middle round whose modular additions read one another."""

        graph = self.primitive.graph
        reached: dict[str, set[str]] = {}
        for component in graph.rounds[round_number].components:
            sources = {
                source
                for selection in component.inputs
                for source, _ in graph.selection_bit_sources(selection)
            }
            inherited = set().union(*(reached.get(source, set()) for source in sources))
            inherited |= sources & additions
            if component.component_id in additions and inherited:
                raise ValueError(
                    f"modular additions of middle round {round_number} must be parallel; "
                    f"{component.component_id} reads {sorted(inherited)[0]}"
                )
            reached[component.component_id] = inherited

    def _halves(self):
        graph = self.primitive.graph
        upper, middle, lower = self.split
        total = upper + middle + lower
        published = dict(graph.round_output_boundaries)
        if upper - 1 not in published:
            raise ValueError(f"the primitive does not publish its state after round {upper - 1}")
        boundary_bits = [
            reference
            for selection in published[upper - 1]
            for reference in graph.selection_bit_sources(selection)
        ]
        boundary = {
            reference: f"lower_state[{index}]" for index, reference in enumerate(boundary_bits)
        }
        top = _Half(self, "upper", range(upper + middle), range(upper), {})
        bottom = _Half(self, "lower", range(upper, total), range(upper + middle, total), boundary)
        bottom.inputs.append(f"array[0..{len(boundary_bits) - 1}] of var 0..1: lower_state;")
        bottom.arrays.append("lower_state")
        top.build()
        bottom.build()
        return top, bottom

    @staticmethod
    def _switch_call(kind, arrays, width, target):
        reversed_arrays = ", ".join(
            f"array1d(0..{width - 1}, [{', '.join(reversed(bits))}])" for bits in arrays
        )
        ordered_arrays = ", ".join(
            f"array1d(0..{width - 1}, [{', '.join(bits)}])" for bits in arrays
        )
        return (
            f"constraint only_large_switch_{kind}_enum({reversed_arrays}, {width // 2}, {width}) = true;",
            f"constraint {kind}_compute({ordered_arrays}, {width}, {target});",
        )

    def cp_model(self) -> MiniZincModel:
        """Return the complete MiniZinc local boomerang model.

        Afterwards :attr:`switch_terms` holds, for each switch, the bit terms
        of its upper left and right operands, lower output and lower right
        operand, followed by the upper output (UBCT) or lower left operand
        (LBCT).
        """

        top, bottom = self._halves()
        constraints = [*top.constraints, *bottom.constraints]
        terms = []
        for index, switch in enumerate(self.switches):
            component = switch.component
            arrays = [
                *top.operands(component),
                bottom.output(component),
                bottom.operands(component)[1],
            ]
            if switch.kind == "ubct":
                arrays.append(top.output(component))
            elif switch.kind == "lbct":
                arrays.append(bottom.operands(component)[0])
            terms.append(tuple(tuple(bits) for bits in arrays))
            constraints.extend(
                self._switch_call(switch.kind, arrays, switch.width, f"middle_p[{index}]")
            )
        self.switch_terms = tuple(terms)
        graph = self.primitive.graph
        output_bits = bottom.bits(graph.output)
        constraints.extend(
            (
                f"constraint sum(upper_{self.nonzero_input}) > 0;",
                f"constraint sum([{', '.join(output_bits)}]) > 0;",
            )
        )
        library = files("claasp.representations.constraints.cp").joinpath(
            "local_boomerang_switches.mzn"
        )
        # Free boundaries come first: Gecode branches in declaration order.
        declarations = (
            *top.inputs,
            *bottom.inputs,
            *top.declarations,
            *bottom.declarations,
            f"array[0..{len(self.switches) - 1}] of var 0..3200: middle_p;",
            "var int: upper_weight = " + (" + ".join(top.weights) or "0") + ";",
            "var int: lower_weight = " + (" + ".join(bottom.weights) or "0") + ";",
            "var int: middle_weight = sum(middle_p);",
            "var int: weight = 2 * upper_weight + middle_weight + 2 * lower_weight;",
            library.read_text(encoding="utf-8").strip(),
        )
        self._query = MiniZincModel(
            declarations,
            tuple(constraints),
            "solve minimize weight;",
            # Only the table global is needed. Including all of globals.mzn
            # makes MiniZinc 2.8 mistype its own global_cardinality library.
            ('include "table.mzn";',),
            (self._output_item(top, bottom),),
            (
                "bit-level upper and lower XOR-differential trails",
                "local BCT/UBCT/LBCT modular-addition switches",
                "legacy capped hundredth-bit switch score",
            ),
        )
        return self._query

    @staticmethod
    def _output_item(top, bottom):
        # Gecode branches on output variables first, so the trail arrays are
        # listed with the free boundaries leading, as in the legacy model.
        names = [*top.arrays[: len(top.inputs)], *bottom.arrays[: len(bottom.inputs)]]
        names += [*top.arrays[len(top.inputs) :], *bottom.arrays[len(bottom.inputs) :]]
        items = [f'"{name} = \\({name})\\n"' for name in names]
        items += [
            f'"{name} = \\({name})\\n"'
            for name in ("middle_p", "upper_weight", "middle_weight", "lower_weight", "weight")
        ]
        return "output [" + ", ".join(items) + "];"

    def mps(self, *, executable="minizinc"):
        """Compile the model to SCIP MPS without solving and wrap its exports."""

        return LocalBoomerangMPS(_compile_mps(self.cp_model().source(), executable))
