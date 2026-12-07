"""Direct constraints for complete circle-linear and circle-difference relations."""

from typing import ClassVar

from claasp.representations.constraints import ConstraintBackend, _direct_model
from claasp.representations.constraints.sat._boolean import _BooleanBuilder
from claasp.representations.constraints.sat._circle_algebra import (
    encode_gauss_sum,
    encode_linear_system,
)
from claasp.representations.constraints.smt._sbox_encoding import _add_sbox_relation
from claasp.semantics.cryptanalysis._circle_algebra import bits
from claasp.semantics.cryptanalysis.circle_components import _XorArithmeticRelation
from claasp.semantics.cryptanalysis.trails import TrailKind


def encode_circle_relation(
    relation,
    kind,
    builder,
    inputs,
    outputs,
    weights,
    factors,
    prefix,
    *,
    maximum_inputs=1 << 12,
    maximum_entries=1 << 20,
):
    """Append an exact local relation, returning an encoded sign when available.

    Affine character sums retain their sign literal. Table and carry models
    optimize absolute coefficients; their signs are independently recomputed
    when decoding a characteristic and return None here for linear relations.
    """
    if isinstance(relation, _XorArithmeticRelation):
        from claasp.representations.constraints.sat.components.modular_add import (
            ModularAddXorDifferentialSATModel,
            ModularAddXorLinearSATModel,
        )

        model = (
            ModularAddXorDifferentialSATModel
            if kind is TrailKind.XOR_DIFFERENTIAL
            else ModularAddXorLinearSATModel
        )(relation.width)
        formula = model.cnf_formula()
        left, right = inputs[: relation.width], inputs[relation.width :]
        groups = (outputs, right, left) if relation.subtract else (left, right, outputs)
        mapping = {
            f"{label}_{i}": name
            for label, names in zip(("left", "right", "output"), groups)
            for i, name in enumerate(names)
        }
        for name in formula.variables:
            if name not in mapping:
                mapping[name] = builder.allocate(f"{prefix}_{name}")
                if name.startswith("weight_"):
                    weights.append(mapping[name])
        indices = {
            i + 1: builder.indices[mapping[name]] for i, name in enumerate(formula.variables)
        }
        for clause, label in zip(formula.clauses, formula.provenance):
            builder.add(
                tuple(indices[abs(literal)] * (1 if literal > 0 else -1) for literal in clause),
                label,
            )
        return False if kind is TrailKind.XOR_DIFFERENTIAL else None
    n = relation.input_basis.width
    if relation.rows is not None and kind is TrailKind.XOR_LINEAR:
        before, after = relation.phase_images
        terms: dict[int, int | bool] = {}
        for label, poly in zip((*inputs, *outputs), (*before, *after)):
            for term in poly:
                terms[term] = builder.xor((terms.get(term, False), builder.indices[label]))
        return encode_gauss_sum(builder, terms, weights, prefix)
    if relation.rows is not None:
        images = relation.coordinate_images
        if all(term.bit_count() <= 2 for poly in images for term in poly):
            source = tuple(builder.indices[name] for name in reversed(inputs))
            rows, rhs = [], []
            for poly, output in zip(images, outputs):
                row = [False] * n
                constant = builder.indices[output]
                for term in poly:
                    if not term:
                        continue
                    positions = tuple(bits(term))
                    constant = builder.xor((constant, builder.and_(source[i] for i in positions)))
                    if len(positions) == 2:
                        i, j = positions
                        row[i] = builder.xor((row[i], source[j]))
                        row[j] = builder.xor((row[j], source[i]))
                rows.append(row)
                rhs.append(constant)
            encode_linear_system(builder, rows, rhs, weights, prefix)
            return False
    # Truth tables are local transition relations, never a circuit whose
    # individual gates would acquire artificial characteristic boundaries.
    m = relation.output_basis.width
    if (
        (1 << n) > maximum_inputs
        or (1 << (n + m)) > maximum_entries
        or (1 << (2 * n)) > maximum_entries
    ):
        raise NotImplementedError(
            f"direct circle {kind.value} relation {prefix!r} ({n} input, {m} output bits) "
            "exceeds the exact local-table budget; no expanded-graph fallback is used"
        )
    table = relation.coordinate_table(maximum_inputs=maximum_inputs)
    weights.extend(
        _add_sbox_relation(
            table,
            kind,
            tuple(inputs),
            tuple(outputs),
            prefix,
            builder.allocate,
            builder.indices,
            builder.add,
            factors,
        )
    )
    return False if kind is TrailKind.XOR_DIFFERENTIAL else None


class CircleComponentSATModel:
    """Encode one whole component relation with exact probability or correlation.

    Input and output variables are MSB-first coordinate labels. Differential
    labels are theta(original circle difference). Linear labels are the usual
    packed character masks. Tables and affine elimination use the same local
    relation; internal rank and counting gates carry no propagation boundaries.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace, CircleBasis
        >>> from claasp.semantics.cryptanalysis.circle_components import CircleComponentRelation
        >>> b = CircleBasis((BinaryBibrace(3, ((2, 1, 0),), (4,)),))
        >>> relation = CircleComponentRelation(b, b, rows=(1, 2, 4), offset=1)
        >>> model = CircleComponentSATModel(relation, 'xor_linear')
        >>> model.cnf_formula().variable_count > 0
        True
    """

    model_provenance_by_kind: ClassVar = {
        kind: _direct_model(
            ConstraintBackend.SAT,
            "CircleComponentSATModel",
            "circle_linear" if kind is TrailKind.XOR_LINEAR else "circle_differential",
            "complete local circle relation with exact affine elimination or table counts",
            "The complete function defines the local coefficient; internal counting gates are not trail boundaries.",
        )
        for kind in TrailKind
    }

    def __init__(self, relation, kind, *, maximum_inputs=1 << 12, maximum_entries=1 << 20):
        self.relation = relation
        self.kind = TrailKind(kind)
        self.model_provenance = self.model_provenance_by_kind[self.kind]
        self.builder = _BooleanBuilder()
        self.inputs = tuple(
            self.builder.allocate(f"input_{i}") for i in range(relation.input_basis.width)
        )
        self.outputs = tuple(
            self.builder.allocate(f"output_{i}") for i in range(relation.output_basis.width)
        )
        self.weights: list[str] = []
        self.factors: list[tuple[int, tuple[int | bool, ...]]] = []
        self.sign = encode_circle_relation(
            relation,
            self.kind,
            self.builder,
            self.inputs,
            self.outputs,
            self.weights,
            self.factors,
            "component",
            maximum_inputs=maximum_inputs,
            maximum_entries=maximum_entries,
        )

    def cnf_formula(self):
        """Return constraints on the complete local circle transition.

        EXAMPLES::

            >>> from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace, CircleBasis
            >>> from claasp.semantics.cryptanalysis.circle_components import CircleComponentRelation
            >>> b = CircleBasis((BinaryBibrace(2),))
            >>> CircleComponentSATModel(CircleComponentRelation(b, b, rows=(1, 2)), 'xor_differential').cnf_formula().clause_count > 0
            True
        """
        return self.builder.formula()


__all__ = ["CircleComponentSATModel"]
