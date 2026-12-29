"""S-box activity on any SPN graph, with exact block branch numbers.

Every graph is read at bit level. The bits of each value are split into
*parts*, each carrying one activity bit, and an S-box is active exactly when a
part it reads is active. Parts follow how the S-boxes read each value: they
are inferred backwards from S-box inputs through bit moves and bitwise XORs,
so bitsliced ciphers get column parts. The remaining bits form S-box-sized
chunks. Any partition gives a sound relaxation; a matching one is tighter.

S-boxes, constants and every component that is linear over GF(2) on the
encoded bits are supported, whatever their unit types. Components that only
see zero-difference inputs and constants, such as a key schedule under a zero
key difference, carry no difference and are left out of the model.

Each linear component becomes a bit matrix over its source bits, split into
independent blocks of parts. Every block states which output parts can be
active given the active input parts (and the converse when the block is
invertible), plus its exact branch number counted in parts. Small blocks get
it from the ranks of their support patterns; large dense blocks need a
certified word branch number, as computed by ``WordwiseActivityAnalysis``.
"""

from collections import Counter
from functools import lru_cache
from hashlib import sha256
from itertools import combinations

from claasp.analysis.component_properties import (
    ComponentProperty,
    PropertyClaim,
    PropertyDomain,
    semantic_component_key,
)
from claasp.analysis.linear_properties import expand_binary_field_matrix
from claasp.components import (
    Add,
    BinaryAffineMap,
    BitVectorSBox,
    BitwiseNot,
    Constant,
    Identity,
    LinearMap,
    Permutation,
    Rotate,
    SBox,
    Shift,
    Xor,
)
from claasp.representations.constraints import ConstraintModelApplication
from claasp.representations.constraints.milp.model import (
    ConstraintSense,
    LinearConstraint,
    LinearExpression,
    LinearVariable,
    MILPModel,
    ObjectiveSense,
    VariableKind,
)
from claasp.unit_types import BinaryExtensionField, Bit

#: Blocks with at most this many parts get an exact pattern branch number.
PATTERN_BRANCH_PARTS = 16


def word_size_for_graph(primitive):
    """Return the common input width of every S-box unit of ``primitive``."""

    widths = {_sbox_width(c) for c in primitive.graph.components if _is_sbox(c)}
    if len(widths) != 1:
        raise NotImplementedError("wordwise activity requires one S-box word size")
    return widths.pop()


def _is_sbox(component):
    return isinstance(component, (SBox, BitVectorSBox))


def _sbox_width(component):
    if isinstance(component, BitVectorSBox):
        return component.inputs[0].array_type.encoded_bit_size
    return component.inputs[0].array_type.unit_type.encoded_bit_size


def certified_branch(component, certificate, word_size):
    """Return the value of an exact word branch-number result for ``component``."""

    key = semantic_component_key(component, PropertyDomain.WORD_LINEAR)
    digest = sha256(repr(key).encode()).hexdigest()[:16]
    identity = (
        f"{key.component_type.rsplit('.', 1)[-1]}:{PropertyDomain.WORD_LINEAR.value}:{digest}"
    )
    if (
        certificate is None
        or certificate.claim is not PropertyClaim.EXACT
        or not certificate.complete
        or certificate.request.property is not ComponentProperty.DIFFERENTIAL_BRANCH_NUMBER
        or certificate.request.domain is not PropertyDomain.WORD_LINEAR
        or certificate.request.option_map.get("word_size") != word_size
        or certificate.provenance.semantic_identity != identity
        or not isinstance(certificate.value, int)
        or isinstance(certificate.value, bool)
        or certificate.value < 1
    ):
        raise ValueError(
            "an exact branch result for this matrix and word size is required; "
            "use WordwiseActivityAnalysis(primitive).model() to compute it"
        )
    return certificate.value


def _linear_rows(component, positions):
    """Return each output bit as the set of input positions it XORs, or None.

    ``positions`` indexes the component's concatenated, MSB-first input bits.
    None means the component is not linear over GF(2) on its encoded bits.
    """

    if isinstance(component, (Identity, BitwiseNot)):
        return [{position} for position in positions]
    if isinstance(component, (Xor, Add)):
        if isinstance(component, Add) and not isinstance(
            component.output_type.unit_type, (Bit, BinaryExtensionField)
        ):
            return None
        width = len(positions) // len(component.inputs)
        return [
            {positions[operand * width + bit] for operand in range(len(component.inputs))}
            for bit in range(width)
        ]
    if isinstance(component, Permutation):
        width = len(positions) // len(component.mapping)
        return [
            {positions[unit * width + bit]} for unit in component.mapping for bit in range(width)
        ]
    if isinstance(component, (Rotate, Shift)):
        return _word_move_rows(component, positions)
    if isinstance(component, LinearMap):
        return _linear_map_rows(component, positions)
    if isinstance(component, BinaryAffineMap):
        width = len(component.matrix)
        return [
            {
                positions[unit * width + column]
                for column, value in enumerate(component.matrix[row])
                if value
            }
            for unit in range(component.output_type.unit_count)
            for row in range(width)
        ]
    return None


def _linear_map_rows(component, positions):
    unit_type = component.inputs[0].array_type.unit_type
    if isinstance(unit_type, Bit):
        matrix = component.matrix
    elif isinstance(unit_type, BinaryExtensionField):
        matrix = expand_binary_field_matrix(component.matrix, unit_type)
    else:
        return None
    return [{positions[column] for column, value in enumerate(row) if value} for row in matrix]


def _word_move_rows(component, positions):
    width = component.output_type.unit_type.encoded_bit_size
    amount = component.amount if component.direction == "left" else -component.amount
    rows = []
    for start in range(0, len(positions), width):
        for bit in range(width):
            source = bit + amount
            if isinstance(component, Rotate):
                rows.append({positions[start + source % width]})
            else:
                rows.append({positions[start + source]} if 0 <= source < width else set())
    return rows


def _blocks(column_parts, rows, row_parts):
    """Split a bit matrix into independent blocks of parts.

    ``column_parts`` maps each column to its input part and ``row_parts`` each
    output part to its row indices. Each block is returned as its input
    parts, its output parts, and its rows (column sets) per output part.
    Output parts that depend on no column belong to no block.
    """

    parent: dict[tuple[str, object], tuple[str, object]] = {}

    def find(item):
        parent.setdefault(item, item)
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    for part in column_parts.values():
        find(("in", part))
    for part, indices in row_parts.items():
        target = find(("out", part))
        for index in indices:
            for column in rows[index]:
                parent[find(("in", column_parts[column]))] = target
    grouped: dict[tuple[str, object], tuple[list, list]] = {}
    for part, indices in row_parts.items():
        if any(rows[index] for index in indices):
            grouped.setdefault(find(("out", part)), ([], []))[1].append(part)
    for part in dict.fromkeys(column_parts.values()):
        root = find(("in", part))
        if root in grouped:
            grouped[root][0].append(part)
    return [
        (inputs, outputs, {part: [rows[index] for index in row_parts[part]] for part in outputs})
        for inputs, outputs in grouped.values()
    ]


def _is_bit_move(sub_rows):
    columns = Counter(column for rows in sub_rows.values() for row in rows for column in row)
    return all(len(row) <= 1 for rows in sub_rows.values() for row in rows) and all(
        count == 1 for count in columns.values()
    )


def _rank(rows):
    basis = {}
    for row in rows:
        while row:
            pivot = row.bit_length() - 1
            if pivot not in basis:
                basis[pivot] = row
                break
            row ^= basis[pivot]
    return len(basis)


def _vanishes(part_rows, mask, active):
    """Return whether some input on ``mask`` is zero outside the output parts ``active``."""

    rows = (row & mask for part, rows in enumerate(part_rows) if part not in active for row in rows)
    return _rank(rows) < mask.bit_count()


@lru_cache(maxsize=256)
def pattern_branch_number(part_rows, part_columns):
    """Return the exact branch number of a bit block, counted in parts.

    ``part_rows[j]`` holds output part ``j``'s rows as column bitmasks and
    ``part_columns[i]`` is input part ``i``'s column mask. A nonzero input
    supported on the parts ``S`` can be zero outside the output parts ``T``
    exactly when the rows outside ``T``, restricted to ``S``, have a
    nontrivial kernel. The smallest ``|S| + |T|`` with such a kernel is the
    branch number.

    EXAMPLES::

        >>> from claasp.representations.constraints.milp._word_activity import (
        ...     pattern_branch_number,
        ... )
        >>> pattern_branch_number(((0b11,),), (0b01, 0b10))  # one-bit XOR
        2
    """

    inputs, outputs = len(part_columns), len(part_rows)
    best = inputs + outputs + 1
    for size in range(1, inputs + 1):
        for chosen in combinations(part_columns, size):
            mask = 0
            for columns in chosen:
                mask |= columns
            for count in range(min(outputs, best - size - 1) + 1):
                if any(
                    _vanishes(part_rows, mask, set(active))
                    for active in combinations(range(outputs), count)
                ):
                    best = size + count
                    break
    return best


def _inverse_links(part_rows, part_columns):
    """Return, per input part, the output parts its inverse reads, or None.

    None means the block is not square and invertible.
    """

    rows = [row for part in part_rows for row in part]
    order = [bit for mask in part_columns for bit in range(mask.bit_length()) if mask >> bit & 1]
    size = len(rows)
    if size != len(order):
        return None
    matrix = [
        [(row >> column) & 1 for column in order] + [int(index == other) for other in range(size)]
        for index, row in enumerate(rows)
    ]
    for column in range(size):
        pivot = next((index for index in range(column, size) if matrix[index][column]), None)
        if pivot is None:
            return None
        matrix[column], matrix[pivot] = matrix[pivot], matrix[column]
        for index in range(size):
            if index != column and matrix[index][column]:
                matrix[index] = [a ^ b for a, b in zip(matrix[index], matrix[column])]
    owners = [part for part, rows_ in enumerate(part_rows) for _ in rows_]
    links = []
    start = 0
    for mask in part_columns:
        bits = range(start, start + mask.bit_count())
        start += mask.bit_count()
        links.append(
            tuple(
                dict.fromkeys(
                    owners[row] for bit in bits for row in range(size) if matrix[bit][size + row]
                )
            )
        )
    return tuple(links)


def _positional(component, rows):
    """Return whether output bit ``k`` reads at most one bit of each operand."""

    if isinstance(component, (Xor, Add)):
        return True
    return all(len(row) <= 1 for row in rows)


class _WordActivityCompiler:
    def __init__(self, model, *, collect_missing=False):
        self.owner = model
        self.primitive = model.primitive
        self.graph = model.primitive.graph
        if model.word_size is not None and (
            not isinstance(model.word_size, int)
            or isinstance(model.word_size, bool)
            or model.word_size < 1
        ):
            raise ValueError("word_size must be a positive integer")
        self.width = word_size_for_graph(self.primitive)
        if model.word_size is not None and model.word_size != self.width:
            raise ValueError("word_size must match the S-box input size")
        self.collect_missing = collect_missing
        self.missing: list[str] = []
        self.variables = []
        self.constraints = []
        self.sboxes = []
        self._parents = {}
        self._zeros: set[str] = set()
        self._nonzero_groups = []
        self._serial = 0
        self._readers: dict[tuple[str, int], list[str]] = {}
        self._inputs = {
            component.component_id: tuple(
                bit
                for selection in component.inputs
                for bit in self.graph.selection_bit_sources(selection)
            )
            for component in self.graph.components
        }
        self._fixed = self._zero_difference_sources(model.zero_difference_inputs)
        self.part_bits = self._infer_parts()
        self.part_of = {bit: part for part, bits in enumerate(self.part_bits) for bit in bits}
        self.part_names = tuple(
            self.binary(f"activity_part_{i}") for i in range(len(self.part_bits))
        )
        self.names: dict[str, tuple[str, ...]] = {}
        for part, bits in enumerate(self.part_bits):
            self.names.setdefault(bits[0][0], ())
            self.names[bits[0][0]] += (self.part_names[part],)
        self._nonzero_groups.append(self.names[model.active_input])

    def _zero_difference_sources(self, zero_inputs):
        fixed = set(zero_inputs)
        for component in self.graph.components:
            if isinstance(component, Constant) or all(
                source in fixed for source, _ in self._inputs[component.component_id]
            ):
                fixed.add(component.component_id)
        return fixed

    def _sizes(self):
        for name, array in self.graph.input_arrays.items():
            yield name, array.array_type.encoded_bit_size
        for component in self.graph.components:
            yield component.component_id, component.output_type.encoded_bit_size

    def _infer_parts(self):
        """Split every live value into parts following how S-boxes read it."""

        self._assigned: dict[tuple[str, int], int] = {}
        self._parts: list[tuple[tuple[str, int], ...]] = []
        for component in reversed(self.graph.components):
            if component.component_id not in self._fixed:
                self._claim_reads(component)
        for name, size in self._sizes():
            if name in self._fixed:
                continue
            if size is None:
                raise NotImplementedError("wordwise activity requires fixed-size values")
            for start in range(0, size, self.width):
                self._claim(
                    (name, bit)
                    for bit in range(start, min(start + self.width, size))
                    if (name, bit) not in self._assigned
                )
        return tuple(self._parts)

    def _claim(self, bits):
        """Make the unassigned live ``bits`` of each source value one part."""

        by_source: dict[str, list[tuple[str, int]]] = {}
        for bit in dict.fromkeys(bits):
            if bit[0] not in self._fixed:
                by_source.setdefault(bit[0], []).append(bit)
        for group in by_source.values():
            if any(bit in self._assigned for bit in group):
                continue
            for bit in group:
                self._assigned[bit] = len(self._parts)
            self._parts.append(tuple(sorted(group, key=lambda item: item[1])))

    def _claim_reads(self, component):
        """Claim the bits one component reads: S-box words, or operands of its parts."""

        bits = self._inputs[component.component_id]
        if _is_sbox(component):
            for start in range(0, len(bits), self.width):
                self._claim(bits[start : start + self.width])
            return
        rows = _linear_rows(component, tuple(range(len(bits))))
        if rows is None or not _positional(component, rows):
            return
        output_parts: dict[int, list[int]] = {}
        for index in range(len(rows)):
            owner = self._assigned.get((component.component_id, index))
            if owner is not None:
                output_parts.setdefault(owner, []).append(index)
        for indices in output_parts.values():
            self._claim_operands(bits, rows, indices)

    def _claim_operands(self, bits, rows, indices):
        """Claim, for each operand, the bits one output part reads from it."""

        operands: dict[int, list[tuple[str, int]]] = {}
        for index in indices:
            for order, position in enumerate(sorted(rows[index])):
                operands.setdefault(order, []).append(bits[position])
        for group in operands.values():
            self._claim(group)

    def binary(self, name):
        self.variables.append(LinearVariable(name, VariableKind.BINARY))
        self._parents[name] = name
        return name

    def constrain(self, coefficients, sense, rhs, label):
        self.constraints.append(
            LinearConstraint(LinearExpression.from_terms(coefficients), sense, rhs, label)
        )

    def root(self, name):
        while self._parents[name] != name:
            self._parents[name] = self._parents[self._parents[name]]
            name = self._parents[name]
        return name

    def is_zero(self, name):
        return self.root(name) in self._zeros

    def mark_zero(self, name):
        self._zeros.add(self.root(name))
        self.constrain({name: 1}, ConstraintSense.EQUAL, 0, f"zero_part_{len(self.constraints)}")

    def equal(self, left, right):
        a, b = self.root(left), self.root(right)
        zero = a in self._zeros or b in self._zeros
        self._parents[b] = a
        self._zeros.discard(b)
        if zero:
            self._zeros.add(a)
        coefficients = Counter((left,))
        coefficients.subtract((right,))
        self.constrain(
            coefficients, ConstraintSense.EQUAL, 0, f"word_wiring_{len(self.constraints)}"
        )

    def at_most(self, target, sources, label):
        """State that ``target`` is active only if one of ``sources`` is."""

        coefficients = Counter(sources)
        coefficients[target] -= 1
        self.constrain(coefficients, ConstraintSense.GREATER_EQUAL, 0, label)

    def at_least(self, target, source, label):
        """State that ``target`` is active whenever ``source`` is."""

        self.constrain({target: 1, source: -1}, ConstraintSense.GREATER_EQUAL, 0, label)

    def relation(self, local, branch, *, invertible=False, input_count=0):
        indicator = self.binary(f"active_relation_{self._serial}")
        self._serial += 1
        for name in local:
            self.constrain(
                {name: 1, indicator: -1},
                ConstraintSense.LESS_EQUAL,
                0,
                f"activate_{len(self.constraints)}",
            )
        coefficients = Counter(local)
        coefficients[indicator] -= branch
        self.constrain(
            coefficients, ConstraintSense.GREATER_EQUAL, 0, f"branch_{len(self.constraints)}"
        )
        if invertible:
            self._invertible_sides(indicator, local[:input_count], local[input_count:])
        return indicator

    def _known_nonzero(self, blocks):
        """Force an invertible component that reads a nonzero group to be active.

        This is implied by the integer activity constraints, but greatly
        strengthens the LP relaxation of full-state linear layers.
        """

        if not blocks or not all(invertible for _, invertible, _, _ in blocks):
            return
        available = {
            self.root(name)
            for _, _, sources, _ in blocks
            for name in sources
            if not self.is_zero(name)
        }
        for group in self._nonzero_groups:
            required = {self.root(name) for name in group if not self.is_zero(name)}
            if required and required <= available:
                terms = Counter(name for activity, _, _, _ in blocks for name in activity)
                self.constrain(
                    terms,
                    ConstraintSense.GREATER_EQUAL,
                    1,
                    f"known_nonzero_{len(self.constraints)}",
                )
                self._nonzero_groups.append(
                    tuple(name for _, _, _, targets in blocks for name in targets)
                )
                return

    def _invertible_sides(self, indicator, source, output):
        for portion in (source, output):
            coefficients = Counter(portion)
            coefficients[indicator] -= 1
            self.constrain(
                coefficients,
                ConstraintSense.GREATER_EQUAL,
                0,
                f"nonzero_side_{len(self.constraints)}",
            )

    def reading(self, bits):
        """Return the activity of the live ``bits`` an S-box reads, or None."""

        live = tuple(dict.fromkeys(bit for bit in bits if bit[0] not in self._fixed))
        if not live:
            return None
        touched = tuple(dict.fromkeys(self.part_of[bit] for bit in live))
        if len(touched) == 1 and set(self.part_bits[touched[0]]) == set(live):
            return self.part_names[touched[0]]
        gathered = self.binary(f"activity_operand_{len(self.variables)}")
        self.at_most(
            gathered,
            tuple(self.part_names[part] for part in touched),
            f"operand_link_{len(self.constraints)}",
        )
        for part in touched:
            if set(self.part_bits[part]) <= set(live):
                self.at_least(
                    gathered, self.part_names[part], f"operand_part_{len(self.constraints)}"
                )
        for bit in live:
            self._readers.setdefault(bit, []).append(gathered)
        return gathered

    def sbox(self, component, bits):
        identifier = component.component_id
        if component.output_type.encoded_bit_size != len(bits) or len(bits) % self.width:
            raise NotImplementedError("wordwise activity requires square S-boxes")
        bijective = sorted(component.table) == list(range(len(component.table)))
        width = self.width
        units = []
        for start in range(0, len(bits), width):
            source = self.reading(bits[start : start + width])
            units.append(source)
            if source is not None:
                self.sboxes.append(source)
        outputs: dict[int, set[int]] = {}
        for index in range(len(bits)):
            outputs.setdefault(self.part_of[(identifier, index)], set()).add(index // width)
        for part, owners in outputs.items():
            name = self.part_names[part]
            sources = tuple(units[unit] for unit in owners if units[unit] is not None)
            whole = len(self.part_bits[part]) == width and len(owners) == 1
            if not sources:
                self.mark_zero(name)
            elif bijective and whole:
                self.equal(name, sources[0])
            else:
                self.at_most(name, sources, f"sbox_link_{len(self.constraints)}")
        if bijective:
            self._link_sbox_inputs(units, outputs)

    def _link_sbox_inputs(self, units, outputs):
        """A bijective S-box with an active input word has an active output part."""

        width = self.width
        for unit, source in enumerate(units):
            touched = tuple(part for part, owners in outputs.items() if unit in owners)
            if source is not None and not (
                len(touched) == 1 and len(self.part_bits[touched[0]]) == width
            ):
                self.at_most(
                    source,
                    tuple(self.part_names[part] for part in touched),
                    f"sbox_output_link_{len(self.constraints)}",
                )

    def linear(self, component, bits, rows):
        identifier = component.component_id
        column_parts = {}
        for bit in dict.fromkeys(bits):
            if bit[0] in self._fixed:
                continue
            part = self.part_of[bit]
            for column in self.part_bits[part]:
                column_parts[column] = part
        matrix = []
        for row in rows:
            counts = Counter(bits[position] for position in row)
            matrix.append(
                frozenset(
                    column
                    for column, count in counts.items()
                    if count % 2 and column in column_parts
                )
            )
        row_parts: dict[int, list[int]] = {}
        for index in range(len(rows)):
            row_parts.setdefault(self.part_of[(identifier, index)], []).append(index)
        linked = set()
        blocks = []
        for inputs, outputs, sub_rows in _blocks(column_parts, matrix, row_parts):
            linked.update(outputs)
            blocks.append(self.block(component, inputs, outputs, sub_rows, column_parts))
        self._known_nonzero(blocks)
        for part in row_parts:
            if part not in linked:
                self.mark_zero(self.part_names[part])

    def block(self, component, inputs, outputs, sub_rows, column_parts):
        """Link one block and return its activity terms, invertibility and parts."""

        columns = [column for column, part in column_parts.items() if part in inputs]
        index = {column: position for position, column in enumerate(columns)}
        part_columns = tuple(
            sum(1 << index[column] for column in columns if column_parts[column] == part)
            for part in inputs
        )
        part_rows = tuple(
            tuple(sum(1 << index[column] for column in row) for row in sub_rows[part])
            for part in outputs
        )
        sources = tuple(self.part_names[part] for part in inputs)
        targets = tuple(self.part_names[part] for part in outputs)
        inverse = _inverse_links(part_rows, part_columns)
        if inverse is not None and len(inputs) == 1:
            self.equal(targets[0], sources[0])
            return targets, True, sources, targets
        for target, rows in zip(targets, part_rows):
            depends = tuple(
                name for name, mask in zip(sources, part_columns) if any(row & mask for row in rows)
            )
            self.at_most(target, depends, f"word_link_{len(self.constraints)}")
        for source, links in zip(sources, inverse or ()):
            self.at_most(
                source,
                tuple(targets[j] for j in links),
                f"inverse_word_link_{len(self.constraints)}",
            )
        branch = self.block_branch(component, inputs, outputs, sub_rows, part_rows, part_columns)
        activity = targets
        if branch is not None and branch >= 2 and len(inputs) + len(outputs) > 2:
            activity = (
                self.relation(
                    sources + targets,
                    branch,
                    invertible=inverse is not None,
                    input_count=len(inputs),
                ),
            )
        return activity, inverse is not None, sources, targets

    def block_branch(self, component, inputs, outputs, sub_rows, part_rows, part_columns):
        """Return the block's branch number in parts, or None when links suffice."""

        if len(inputs) + len(outputs) <= PATTERN_BRANCH_PARTS:
            return pattern_branch_number(part_rows, part_columns)
        # Certified branch numbers count whole words of a linear map. Other large
        # blocks, and blocks whose parts split words, keep only their part links.
        if (
            _is_bit_move(sub_rows)
            or not isinstance(component, LinearMap)
            or not self._word_aligned(component, inputs + outputs)
        ):
            return None
        certificate = self.owner.branch_numbers.get(component.component_id)
        if self.collect_missing and certificate is None:
            self.missing.append(str(component.component_id))
            return None
        return certified_branch(component, certificate, self.width)

    def _word_aligned(self, component, parts):
        """Return whether every part lies in one word of the component's own bits."""

        positions: dict[tuple[str, int], int] = {}
        for position, bit in enumerate(self._inputs[component.component_id]):
            positions.setdefault(bit, position)
        for index in range(component.output_type.encoded_bit_size):
            positions[(component.component_id, index)] = index
        for part in parts:
            words = {
                positions[bit] // self.width if bit in positions else None
                for bit in self.part_bits[part]
            }
            if len(words) != 1 or None in words:
                return False
        return True

    def _link_sbox_readers(self):
        """An active part whose bits all feed gathered S-box inputs activates one."""

        for part, bits in enumerate(self.part_bits):
            if all(bit in self._readers for bit in bits):
                readers = tuple(dict.fromkeys(name for bit in bits for name in self._readers[bit]))
                self.at_most(
                    self.part_names[part], readers, f"sbox_reader_link_{len(self.constraints)}"
                )

    def build(self):
        for component in self.graph.components:
            identifier = component.component_id
            if identifier in self._fixed:
                continue
            bits = self._inputs[identifier]
            if _is_sbox(component):
                self.sbox(component, bits)
                continue
            rows = _linear_rows(component, tuple(range(len(bits))))
            if rows is None:
                raise NotImplementedError(
                    f"no wordwise activity semantics for {type(component).__name__}"
                )
            self.linear(component, bits, rows)
        self._link_sbox_readers()
        self.constrain(
            Counter(self.names[self.owner.active_input]),
            ConstraintSense.GREATER_EQUAL,
            1,
            "nonzero_activity_input",
        )
        if not self.sboxes:
            raise ValueError("primitive has no S-box that can carry a difference")
        self.owner._sbox_variables = tuple(self.sboxes)
        return MILPModel(
            tuple(self.variables),
            tuple(self.constraints),
            LinearExpression.from_terms(Counter(self.sboxes)),
            ObjectiveSense.MINIMIZE,
            (ConstraintModelApplication(self.owner.model_provenance),),
        )
